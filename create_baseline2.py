import hashlib
import json
import os

# The file we want to protect
FILE_TO_PROTECT = "defender2.py"
# The file where we will store the "trusted" hash
BASELINE_FILE = "baseline.json"

def get_file_hash(filepath):
    """Calculates the SHA-256 hash of a file."""
    try:
        sha256_hash = hashlib.sha256()
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except FileNotFoundError:
        print(f"[!] ERROR: File not found: '{filepath}'")
        print("    Cannot create baseline. Make sure the file exists.")
        return None
    except Exception as e:
        print(f"[!] ERROR: Could not hash file: {e}")
        return None

def main():
    print(f"--- Baseline Creation Tool ---")
    print(f"This tool will create a 'known good' hash for '{FILE_TO_PROTECT}'.")
    
    current_hash = get_file_hash(FILE_TO_PROTECT)
    
    if current_hash:
        print(f"[i] Current hash for '{FILE_TO_PROTECT}': {current_hash}")
        
        baseline_data = {
            FILE_TO_PROTECT: current_hash
        }
        
        try:
            with open(BASELINE_FILE, "w") as f:
                json.dump(baseline_data, f, indent=4)
            print(f"[+] SUCCESS: Baseline saved to '{BASELINE_FILE}'.")
            print(f"    Your '{FILE_TO_PROTECT}' is now trusted.")
        except Exception as e:
            print(f"[!] ERROR: Could not write to baseline file: {e}")

if __name__ == "__main__":
    if not os.path.exists(FILE_TO_PROTECT):
        print(f"ERROR: The file '{FILE_TO_PROTECT}' does not exist in this directory.")
        print(f"Please make sure you have saved the {FILE_TO_PROTECT} file.")
    else:
        main()