import webbrowser
import sys
import subprocess
import select
from urllib.parse import urlparse

def content_read():
    with open('nmap_result.txt', 'r') as file:
        content = file.read()
        return content

def cmd(cmd_command):
    return subprocess.getoutput(cmd_command).strip()

def timed_input(prompt, timeout=10, default='y'):
    """Bash-like timed input using standard library select."""
    print(f"{prompt} [Y/n] (Auto-continuing in {timeout}s): ", end='', flush=True)

    ready, _, _ = select.select([sys.stdin], [], [], timeout)
    
    if ready:
        user_input = sys.stdin.readline().strip().lower()
        return user_input if user_input != "" else default
    else:
        print(f"\nTimeout! Defaulting to '{default}'")
        return default

if __name__ == "__main__":
    ip_addr = sys.argv[1]
    content = content_read()
    bsh = f"curl -I -s http://{ip_addr} | grep -i 'location:' | awk '{{print $2}}'"
    location_redirect = cmd(bsh)
    full_host = urlparse(location_redirect).netloc
    domain_only = full_host.replace("www.", "")
    if "http" in content:
        status_code = subprocess.getoutput(f"curl -s -o /dev/null -w '%{{http_code}}' http://{ip_addr}")
        if '301' in status_code:
            print("Adding entry to /etc/hosts\n")
            print("Location redirect: " + location_redirect)
            bsh = f"echo '{ip_addr} {domain_only}' | sudo tee -a /etc/hosts"
            cmd(bsh)
            print("Modified /etc/hosts\n") 
        
        subfinder_query = timed_input("Find subdomains [Y/n] ", timeout=5)
        
        if 'y' in subfinder_query.lower():
            subfinder_results = cmd(f"subfinder -d {domain_only} -silent")
            bsh_command = f"{subfinder_results} > subfinder_result.txt"
            cmd(bsh_command)
            for subdomain in subfinder_results.splitlines():
                print(f" {cmd(f"host {subdomain}")}")
            try:
                bsh = f"curl -s 'https://crt.sh/?q={domain_only}&output=json' | jq -r '.[].name_value' 2>/dev/null | tr ' ' '\n' | sort -u"
                crt_logs_output = cmd(bsh)
                print("Certificate transparency logs (crt.sh) \n")
                
            except:
                print("Failed to resolve crt.sh\n")

            
        webbrowser.open_new(f"http://{ip_addr}")
    
    if "139" or "445" in content:
        #run impacket samrdump.py script
        bsh = f"impacket-samrdump {ip_addr}"
        samrdump_output = cmd(bsh)
        print("\n\nimpacket-samrdump\n" + samrdump_output)
        #smbmap / crackmapexec for further enum
        #check out enum4linux-ng to enumerate via rpcclient and extract too much of info
