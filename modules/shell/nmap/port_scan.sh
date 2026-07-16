sudo nmap --script-updatedb #update nse scripts


### FTP 
#first you need to do target scanning using nmap and find open ports

#if port 21 open
sudo nmap -sV -p21 -sC -A <ip>
# ftp-anon script for anonymous access footprinting
# ftp-syst for STAT command

# use --script-trace option in scans
# heavy verbose info parsing is difficult and can be thought to give it to the LLMs to handle 

nc -nv <ip> 21
telnet <ip> 21

#if ftp server runs with tls/ssl encryption

openssl s_client -connect <ip>:21 -starttls ftp
#ssl cert allows to recognize hostname and in most cases email address

### SMB
sudo nmap <ip> -sV -sC -p139,445

#nmap won't return much in case of SMB so we use rpcclient
#rpcclient perform MS-RPC functions

### NFS
sudo nmap <ip> -p111,2049 -sV -sC
sudo nmap --script nfs* <ip> -sV -p111,2049

### SMTP
sudo nmap <ip> -sC -sV -p25
sudo nmap <ip> -p25 --script smtp-open-relay -v
