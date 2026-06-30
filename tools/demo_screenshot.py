'''
Demo Screenshot
'''

from tqdm import tqdm
from colorama import Fore, Style

print(Fore.RED + r"""
  _      _   _  _____                                 
 | |    | \ | |/ ____|                                
 | |    |  \| | (___   ___ __ _ _ __  _ __   ___ _ __ 
 | |    | . ` |\___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
 | |____| |\  |____) | (_| (_| | | | | | | |  __/ |   
 |______|_| \_|_____/ \___\__,_|_| |_|_| |_|\___|_|   
                                                          
    """ + Style.RESET_ALL)

print(Fore.CYAN + "=========================================" + Style.RESET_ALL)
print(Fore.CYAN + "          LNScanner v1.0" + Style.RESET_ALL)
print(Fore.CYAN + "      Local Network Scanner" + Style.RESET_ALL)
print(Fore.CYAN + "-----------------------------------------" + Style.RESET_ALL)
print(Fore.CYAN + " Author : Reza Abbaasi" + Style.RESET_ALL)
print(Fore.CYAN + " GitHub : github.com/Reza-Abbaasi" + Style.RESET_ALL)
print(Fore.CYAN + " License: MIT" + Style.RESET_ALL)
print(Fore.CYAN + " Use ONLY on networks you own,\n or have permission to test." + Style.RESET_ALL)
print(Fore.CYAN + "=========================================\n" + Style.RESET_ALL)
    
print(Fore.GREEN + "-----------------------------------------" + Style.RESET_ALL)
print(Fore.GREEN + "[+] Loaded 39572 vendors" + Style.RESET_ALL)
print(Fore.GREEN + "-----------------------------------------\n" + Style.RESET_ALL)

print('''
[1] Start Scan
[2] Exit

Select: 1

[+] Detected Network: 192.168.1.0/24

Scanning Network: 100%|██████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████████| 254/254 [00:01<00:00, 166.90it/s]

''')

print(Fore.YELLOW + "================ Scan Results ================\n" + Style.RESET_ALL)

print("#   IP Address        MAC Address         Vendor           Guess          Port Services")

print(Fore.YELLOW + "-" * 85 + Style.RESET_ALL)

print("1   192.168.1.1       12-34-56-78-9A-BC   TP-Link          Router         80/HTTP, 443/HTTPS")

print("2   192.168.1.15      BC-A9-87-65-43-21   Asus             Windows PC     445/SMB")

print("3   192.168.1.18      This Device         Local Host       Windows PC     445/SMB")



print(Fore.YELLOW + "\n==============================================\n" + Style.RESET_ALL)


print(Fore.CYAN + "\n──────── Summary ────────\n" + Style.RESET_ALL)
    
print("Devices Found : 3")
print("Scan Duration : 2.76 sec")

print(Fore.CYAN + "\n─────────────────────────\n" + Style.RESET_ALL)

print("\nPress Enter to exit...\n")

