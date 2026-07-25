#!/bin/bash 

# Student details:
# Student name: Itai Dvir
# Student code: s11
# Program Code: NX212
# Class code: TMagen773639
# Lecturer: Tzah Azoalis

# Global Variables
TARGET_FILE=""
OUT_DIR="analyzer_results_$(date +%Y%m%d_%H%M%S)"
REPORT_FILE="$OUT_DIR/summary_report.txt"
START_TIME=$(date +%s)
VOL_PROFILE=""

# 1.1 Check the current user, exit if not 'root'.
function CHECK_ROOT () {
    echo "[*] Checking user privileges..."
    if [[ $EUID -ne 0 ]]; then
        echo "[!] Error: You must run this script as root. Try using sudo."
        exit 1
    fi
    echo "[+] Running as root. Let's proceed."
}

# 1.2 Allow the user to specify the filename; check if the file exists; creating an output directory for the results   
function GET_FILE () {
    read -r -p "Please enter the full path to the file to analyze (HDD/Memory image): " TARGET_FILE
    if [[ ! -f "$TARGET_FILE" ]]; then
        echo "[!] Error: The file '$TARGET_FILE' does not exist. Check the path and try again."
        exit 1
    fi
    
    echo "[+] Target file verified: $TARGET_FILE"
    
    mkdir -p "$OUT_DIR"
    echo "--- Forensic Analysis Report ---" > "$REPORT_FILE"
    echo "Date: $(date)" >> "$REPORT_FILE"
    echo "Target: $TARGET_FILE" >> "$REPORT_FILE"
}

# 1.3 Create a function to install the forensics tools if missing.
function INSTALL_TOOLS () {
    echo "[*] Verifying required tools are installed..."
    local tools_list=("bulk-extractor" "binwalk" "foremost" "strings" "volatility")
    
    for tool in "${tools_list[@]}"; do
        if ! command -v "$tool" &> /dev/null; then
            echo "[-] Tool '$tool' is missing. Installing it now..."
            apt-get update -yqq
            apt-get install -yqq "$tool"
        else
            echo "[+] '$tool' is already installed."
        fi
    done
}

# 1.4 Use different carvers to automatically extract data.
# 1.5 Data should be saved into a directory.
function RUN_CARVERS () {
    echo "[*] Starting data carving phase. This might take a few minutes..."
    
    echo " -> Running foremost..."
    foremost -i "$TARGET_FILE" -o "$OUT_DIR/foremost_output" -Q
    
    echo " -> Running binwalk..."
    binwalk --extract --directory="$OUT_DIR/binwalk_output" "$TARGET_FILE" --run-as=root > /dev/null
    
    echo " -> Running bulk_extractor..."
    bulk_extractor -o "$OUT_DIR/bulk_extractor_output" "$TARGET_FILE" -q
    
    echo "[+] Data carving finished. Results saved in $OUT_DIR"
}

# 1.6 Attempt to extract network traffic; if found, display to the user the location and size.
function EXTRACT_NETWORK () {
    echo "[*] Searching for extracted network traffic (pcap files)..."
    local found_pcaps
    found_pcaps=$(find "$OUT_DIR" -type f -name "*.pcap" 2>/dev/null)
    
    if [[ -n "$found_pcaps" ]]; then
        echo "[+] Network traffic files discovered:" | tee -a "$REPORT_FILE"
        for pcap in $found_pcaps; do
            local file_size
            file_size=$(du -sh "$pcap" | cut -f1)
            echo "    Location: $pcap | Size: $file_size" | tee -a "$REPORT_FILE"
        done
    else
        echo "[-] No network traffic (pcap) files found in the extraction." | tee -a "$REPORT_FILE"
    fi
}

# 1.7 Check for human-readable (exe files, passwords, usernames, etc.).
function FIND_HUMAN_READABLE () {
    echo "[*] Extracting and filtering human-readable strings..."
    
    # Extract all strings first
    strings "$TARGET_FILE" > "$OUT_DIR/all_strings.txt"
    
    # Filter for interesting keywords
    grep -iE "password|passwd|username|login|admin" "$OUT_DIR/all_strings.txt" > "$OUT_DIR/credentials_found.txt"
    grep -i "\.exe$" "$OUT_DIR/all_strings.txt" > "$OUT_DIR/executables_found.txt"
    
    echo "[+] String extraction complete. Check credentials_found.txt and executables_found.txt."
}

# 2.1 Check if the file can be analyzed in Volatility; if yes, run Volatility.
# 2.2 Find the memory profile and save it into a variable.
# 2.3 Display the running processes.
# 2.4 Display network connections.
# 2.5 Attempt to extract registry information.
function VOLATILITY_ANALYSIS () {
    echo "[*] Initiating Volatility memory analysis..."
    
    # Attempting to get the image profile
    echo " -> Running imageinfo to find profile..."
    local imageinfo_out
    imageinfo_out=$(volatility -f "$TARGET_FILE" imageinfo 2>/dev/null)
    
    # Extracting the first suggested profile
    VOL_PROFILE=$(echo "$imageinfo_out" | grep "Suggested Profile(s)" | awk '{print $4}' | sed 's/,//g')
    
    if [[ -n "$VOL_PROFILE" && "$VOL_PROFILE" != "No" && "$VOL_PROFILE" != "Instantiated" ]]; then
        echo "[+] Valid memory profile identified: $VOL_PROFILE" | tee -a "$REPORT_FILE"
        
        echo " -> Extracting running processes (pslist)..."
        volatility -f "$TARGET_FILE" --profile="$VOL_PROFILE" pslist > "$OUT_DIR/vol_processes.txt" 2>/dev/null
        
        echo " -> Extracting network connections (netscan)..."
        volatility -f "$TARGET_FILE" --profile="$VOL_PROFILE" netscan > "$OUT_DIR/vol_network.txt" 2>/dev/null
        
        echo " -> Extracting registry information (hivelist)..."
        volatility -f "$TARGET_FILE" --profile="$VOL_PROFILE" hivelist > "$OUT_DIR/vol_registry.txt" 2>/dev/null
        
        echo "[+] Memory analysis completed successfully."
    else
        echo "[-] The file does not appear to be a supported memory dump, or no valid profile was found. Skipping Volatility steps." | tee -a "$REPORT_FILE"
    fi
}

# 3.1 Display general statistics (time of analysis, number of found files, etc.).
# 3.2 Save all the results into a report (name, files extracted, etc.).
function GENERATE_RESULTS () {
    echo "[*] Compiling final statistics..."
    local end_time
    end_time=$(date +%s)
    local elapsed_time=$((end_time - START_TIME))
    local total_files
    total_files=$(find "$OUT_DIR" -type f | wc -l)
    
    echo "" >> "$REPORT_FILE"
    echo "--- General Statistics ---" >> "$REPORT_FILE"
    echo "Total analysis time: $elapsed_time seconds" >> "$REPORT_FILE"
    echo "Total files extracted/created: $total_files" >> "$REPORT_FILE"
    
    echo "========================================="
    echo "             ANALYSIS DONE               "
    echo "========================================="
    echo "Time taken: $elapsed_time seconds"
    echo "Total files generated: $total_files"
    echo "Report saved to: $REPORT_FILE"
}

# 3.3 Zip the extracted files and the report file.
function ZIP_RESULTS () {
    echo "[*] Compressing results..."
    local zip_filename="TMAGEN773639.s11.NX212.zip"
    
    zip -r "$zip_filename" "$OUT_DIR" &>/dev/null
    
    echo "[+] Everything has been packed into $zip_filename"
}

# Main function 
function MAIN () {
    CHECK_ROOT
    GET_FILE
    INSTALL_TOOLS
    RUN_CARVERS
    EXTRACT_NETWORK
    FIND_HUMAN_READABLE
    VOLATILITY_ANALYSIS
    GENERATE_RESULTS
    ZIP_RESULTS
}

MAIN
