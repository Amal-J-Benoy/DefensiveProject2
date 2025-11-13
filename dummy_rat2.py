import os
import sys
import time
import winreg  # Used to create the "malicious" persistence key
import ctypes 

# CONFIGURATION 
# This is the "malicious" registry key our defender will look for.
REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
KEY_NAME = "FakeUpdater" # The name of the malicious entry

def get_exe_path():
    """Get the absolute path to this .exe file."""
    if getattr(sys, 'frozen', False):
        # We are running in a bundled .exe (PyInstaller)
        return sys.executable
    else:
        # We are running as a .py script
        return os.path.abspath(__file__)

def is_admin():
    """Check if the script is running with administrator privileges."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

def create_persistence(exe_path):
    """Creates a registry key to run this .exe on startup."""
    print(f"[i] Attempting to create persistence key...")
    print(f"    Path: HKEY_CURRENT_USER\\{REG_PATH}")
    print(f"    Name: {KEY_NAME}")
    print(f"    Value: {exe_path}")
    
    try:
        # Open the registry key
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_WRITE)
        # Set the value
        winreg.SetValueEx(key, KEY_NAME, 0, winreg.REG_SZ, exe_path)
        # Close the key
        winreg.CloseKey(key)
        print("[+] SUCCESS: Persistence key created.")
        print("[i] The 'defender.py' tool should now find this on its next behavioral scan.")
        
    except FileNotFoundError:
        print("[!] ERROR: Registry path not found.")
    except PermissionError:
        print("[!] ERROR: Permission denied. Could not write to registry.")
    except Exception as e:
        print(f"[!] ERROR: An unexpected error occurred: {e}")
        if not is_admin():
            print("[i] Hint: Registry operations often require running as Administrator.")

def main_loop():
    """Main 'alive' loop for the dummy RAT."""
    print("\n--- 'RAT' is alive ---")
    print("This process will stay open to simulate a running RAT.")
    print("The defender tool can now find it by its behavior or signature.")
    print("(Press Ctrl+C in this window to stop this process)")
    
    loop_count = 1
    while True:
        print(f"[i] ...'RAT' is alive... (Loop {loop_count})")
        time.sleep(10)
        loop_count += 1

if __name__ == "__main__":
    print("--- Dummy RAT Simulator (HARMFUL BEHAVIOR) ---")
    print("This file is a HARMLESS test for a cybersecurity project.")
    print("It will attempt to create a REAL Windows Registry key")
    print("to simulate malicious 'persistence' behavior.")
    print("--------------------------------------------------")
    
    my_path = get_exe_path()
    create_persistence(my_path)
    
    try:
        main_loop()
    except KeyboardInterrupt:
        print("\n[i] 'RAT' process terminated by user.")
        sys.exit(0)