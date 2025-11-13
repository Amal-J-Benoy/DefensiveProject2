import psutil
import hashlib
import time
import os
import threading
import json
import sys
import winreg 
import cv2   #bdvjhbdfbdfbbgjnbgf
#  CONFIGURATION 
THREAT_DB_FILE = "threat_db.json"
BASELINE_FILE = "baseline.json"   
SELF_FILE_PATH = "defender2.py" 

#  HEURISTICS 
SUSPICIOUS_NAMES = [
    "svchost.exe",
    "lsass.exe",
    "winupdater.exe",
    "taskmgr.exe",
    "services.exe",
    "wininit.exe"
]
SUSPICIOUS_PATHS = [
    os.path.join(os.path.expanduser('~'), 'Downloads').lower(),
    os.path.join(os.path.expanduser('~'), 'AppData').lower(),
    os.path.join(os.path.expanduser('~'), 'Temp').lower(),
    os.environ.get('TEMP', '').lower(),
    os.environ.get('TMP', '').lower()
]

# HELPER FUNCTIONS 

def get_file_hash(filepath):
    """Calculates the SHA-256 hash of a file."""
    try:
        sha256_hash = hashlib.sha256()
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except FileNotFoundError:
        return None
    except PermissionError:
        return None
    except Exception as e:
        print(f"  [!] Error hashing {filepath}: {e}")
        return None

def terminate_process(pid):
    """Attempts to terminate a process by its PID."""
    try:
        p = psutil.Process(pid)
        p_name = p.name()
        p.terminate()
        print(f"\n[!!!] TERMINATED process {p_name} (PID: {pid}) [!!!]\n")
        return True
    except psutil.NoSuchProcess:
        print(f"  [!] Process {pid} no longer exists.")
    except psutil.AccessDenied:
        print(f"  [!] Access DENIED. Could not terminate {pid}. (Run as Admin?)")
    except Exception as e:
        print(f"  [!] Error terminating {pid}: {e}")
    return False

def load_threat_db():
    """Loads the external threat database."""
    try:
        with open(THREAT_DB_FILE, "r") as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"[i] Threat database '{THREAT_DB_FILE}' not found. Will create it.")
        return {}
    except json.JSONDecodeError:
        print(f"[!] Error reading threat database. Is it formatted correctly?")
        return {}

def add_hash_to_db(file_hash, threat_name):
    """Adds a new, learned hash to the external database."""
    db = load_threat_db()
    if file_hash not in db:
        print(f"  [+] LEARNING: Adding new hash {file_hash[:10]}... as '{threat_name}'")
        db[file_hash] = threat_name
        try:
            with open(THREAT_DB_FILE, "w") as f:
                json.dump(db, f, indent=4)
        except Exception as e:
            print(f"  [!] CRITICAL: Could not write to threat database: {e}")

# LAYER 0: FILE INTEGRITY MONITOR 

def check_self_integrity():
    """Checks if this script (defender.py) has been tampered with."""
    print("--- [ Layer 0: Integrity Check ] ---")
    try:
        with open(BASELINE_FILE, "r") as f:
            baseline_data = json.load(f)
    except FileNotFoundError:
        print(f"[!] CRITICAL: Baseline file not found: '{BASELINE_FILE}'")
        print("    Cannot verify integrity. Run 'create_baseline.py' first.")
        return False
    
    trusted_hash = baseline_data.get(SELF_FILE_PATH)
    current_hash = get_file_hash(SELF_FILE_PATH)

    if current_hash == trusted_hash:
        print("[+] SUCCESS: Integrity confirmed. Tool is safe to run.")
        print("--------------------------------------\n")
        return True
    else:
        print("[X] !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
        print("[X] !!! CRITICAL WARNING: TAMPERING DETECTED !!!")
        print(f"[X] ! This script ('{SELF_FILE_PATH}') may be compromised!")
        print(f"[X] ! Trusted Hash:   {trusted_hash}")
        print(f"[X] ! Current Hash:   {current_hash}")
        print("[X] ! SHUTTING DOWN IMMEDIATELY FOR SAFETY.")
        print("[X] !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
        return False

#  LAYER 1: SIGNATURE-BASED SCAN 

def scan_by_signature(known_hashes):
    """Finds threats by matching file hashes against the database."""
    print("[1] Scanning by file signature (hash)...")
    detected_threats = []
    
    for proc in psutil.process_iter(['pid', 'name', 'exe']):
        if not proc.info['exe'] or proc.info['pid'] == 0:
            continue
        
        file_hash = get_file_hash(proc.info['exe'])
        if file_hash in known_hashes:
            threat_name = known_hashes[file_hash]
            print(f"  [!] SIGNATURE MATCH FOUND: {threat_name}")
            print(f"      Process: {proc.info['name']} (PID: {proc.info['pid']})")
            detected_threats.append(proc.info)
            
    return detected_threats

#  LAYER 2: BEHAVIORAL SCAN (PERSISTENCE) 

def scan_for_persistence():
    """Scans for suspicious new persistence keys in the registry."""
    global KNOWN_BAD_HASHES
    
    print("\n[2] Scanning for suspicious persistence keys (Behavior)...")
    detected_threats = []
    
    run_keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]
    
    for hive, key_path in run_keys:
        try:
            with winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
                i = 0
                while True:
                    try:
                        name, value, type = winreg.EnumValue(key, i)
                        i += 1
                        
                        # --- THIS IS THE SIMPLIFIED HEURISTIC ---
                        # We are *only* looking for our demo file's name.
                        
                        if name == "FakeUpdater":
                            print(f"  [!] PERSISTENCE HEURISTIC MATCH FOUND:")
                            print("      Reason: 'FakeUpdater' name match (Demo).")
                            print(f"      Key: {key_path}")
                            print(f"      Name: {name}")
                            print(f"      Value: {value}")
                            
                            # --- SELF-LEARNING LOGIC ---
                            file_hash = get_file_hash(value)
                            
                            if file_hash and file_hash not in KNOWN_BAD_HASHES:
                                print(f"  [!] NEW THREAT DETECTED! Learning new hash...")
                                add_hash_to_db(file_hash, f"Project: Auto-Learned RAT ({name})")
                                KNOWN_BAD_HASHES = load_threat_db()

                    except OSError:
                        break # No more values
        except FileNotFoundError:
            continue # Key doesn't exist, which is fine
        except Exception as e:
            if "Access is denied" in str(e):
                print(f"  [!] Access denied to registry key: {key_path} (Try running as Admin)")
            else:
                print(f"  [!] Error scanning registry: {e}")
                
    return detected_threats

#  LAYER 3: PAPER-SPECIFIC SCAN (WEBCAM) 

def scan_webcam_access():
    """Checks if the webcam is in use by another process."""
    print("\n[3] Scanning for covert webcam access (Paper-Specific)...")
    
    cap = None
    try:
        cap = cv2.VideoCapture(0) 
        
        if not cap.isOpened():
            print("  [!] CRITICAL: WEBCAM (Index 0) IS IN USE! (isOpened() failed)")
            print("      This could be your Camera app or a RAT.")
            return 

        ret, frame = cap.read()
        
        if not ret:
            print("  [!] CRITICAL: WEBCAM (Index 0) IS IN USE! (read() failed)")
            print("      This could be your Camera app or a RAT.")
        
    except Exception as e:
        print(f"  [!] Could not scan webcam: {e}")
    finally:
        if cap and cap.isOpened():
            cap.release()

#  LAYER 4: HEURISTIC SCAN (MASQUERADING)

def scan_for_masquerading():
    """Scans for processes masquerading as system files."""
    print("\n[4] Scanning for masquerading processes (Heuristic)...")
    detected_threats = []
    
    try:
        # Get the one, true system path
        legit_path = os.path.join(os.environ.get('SystemRoot', 'C:\\Windows'), 'System32').lower()
    except Exception as e:
        print(f"  [!] Could not determine System32 path: {e}")
        return detected_threats

    for proc in psutil.process_iter(['pid', 'name', 'exe']):
        try:
            if not proc.info['exe'] or proc.info['pid'] == 0:
                continue

            proc_name = proc.info['name'].lower()
            
            # 1. Is the name in our suspicious list?
            if proc_name in SUSPICIOUS_NAMES:
                # 2. If so, get its full path
                proc_path = os.path.dirname(proc.info['exe']).lower()
                
                # 3. Is the path *different* from the real System32 path?
                if proc_path != legit_path:
                    print(f"  [!] MASQUERADING THREAT DETECTED!")
                    print(f"      Process: {proc.info['name']} (PID: {proc.info['pid']})")
                    print(f"      Reason: Running from a non-standard path:")
                    print(f"      Path: {proc_path}")
                    print(f"      (Expected: {legit_path})")
                    detected_threats.append(proc.info)

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        except Exception as e:
            print(f"  [!] Error scanning process {proc.info.get('name')}: {e}")

    return detected_threats

#  LAYER 5: REMEDIATION 

def run_remediation(all_threats):
    """Asks user to kill found threats."""
    if not all_threats:
        print("\n--- Scan Complete. System appears clean. ---")
        return

    print("\n\n--- !!! THREATS DETECTED !!! ---")
    for pid, name in all_threats.items():
        print(f"  - Threat: {name} (PID: {pid})")
        
    print("\n--- [ Layer 5: Remediation ] ---")
    for pid, name in all_threats.items():
        if not psutil.pid_exists(pid):
            print(f"  [i] Process {name} (PID: {pid}) already terminated.")
            continue
            
        try:
            choice = input(f"Terminate {name} (PID: {pid})? [y/n]: ").lower()
        except Exception:
            choice = 'n' # Default to no if input fails
            
        if choice == 'y':
            terminate_process(pid)
        else:
            print(f"  [i] Skipping {name} (PID {pid}).")

#  MAIN CONTROL LOOP 

def main():
    if not check_self_integrity():
        sys.exit(1) 
    
    global KNOWN_BAD_HASHES
    
    KNOWN_BAD_HASHES = load_threat_db()
    
    print("--- Defensive Toolkit Initializing ---")
    print("This tool will monitor for suspicious processes based on:")
    print(" 1. File Hash (Signature)")
    print(" 2. Suspicious Behavior (Persistence)")
    print(" 3. Covert Webcam Access (Paper-Specific)")
    print(" 4. Process Masquerading (Heuristic)")
    print(f"Loaded {len(KNOWN_BAD_HASHES)} known bad hashes.")
    print("--------------------------------------\n")
    
    try:
        while True:
            KNOWN_BAD_HASHES = load_threat_db()
            all_threats = {} 
            
            # Run all detection layers
            threats_masq = scan_for_masquerading() # Layer 4
            scan_webcam_access()            # Layer 3
            scan_for_persistence()          # Layer 2 (Learns)
            threats_sig = scan_by_signature(KNOWN_BAD_HASHES) # Layer 1
            
            # Collate results
            for threat in threats_sig:
                all_threats[threat['pid']] = threat['name']
            
            for threat in threats_masq: 
                all_threats[threat['pid']] = threat['name']
            
            # Run remediation
            run_remediation(all_threats)   
            
            print(f"\nScanning again in 15 seconds... (Press Ctrl+C to stop)")
            time.sleep(15)
            
    except KeyboardInterrupt:
        print("\n\n--- Defensive Toolkit Shutting Down ---")

if __name__ == "__main__":
    main()