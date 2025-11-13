import sys
import hashlib
import os

def get_file_hash(filepath):
    """Calculates the SHA-256 hash of a file."""
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            # Read and update hash in chunks
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except FileNotFoundError:
        print(f"[!] ERROR: File not found at path: {filepath}")
        return None
    except PermissionError:
        print(f"[!] ERROR: Permission denied. Could not read file: {filepath}")
        return None
    except Exception as e:
        print(f"[!] An unexpected error occurred: {e}")
        return None

def main():
    print("--- File Hash Utility (SHA-256) ---")
    
    # Check if a file path was provided as an argument
    if len(sys.argv) < 2:
        print("Usage: python hash_checker2.py <path_to_file>")
        print("Example: python hash_checker2.py dist/dummy_rat2.exe") 
        sys.exit(1)
        
    filepath = sys.argv[1]
    
    if not os.path.exists(filepath):
        print(f"[!] ERROR: File not found at path: {filepath}")
        sys.exit(1)

    print(f"[i] Calculating SHA-256 hash for: {filepath}...")
    file_hash = get_file_hash(filepath)
    
    if file_hash:
        print("\n------------------------------------------------------------------")
        print(f"  File: {os.path.basename(filepath)}")
        print(f"  Hash: {file_hash}")
        print("------------------------------------------------------------------")
        print("You can copy this hash and paste it into your 'threat_db.json' file.")

if __name__ == "__main__":
    main()