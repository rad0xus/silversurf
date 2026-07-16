for sub in $(cat /opt/useful/seclists/Discovery/DNS/subdomains-top1million-110000.txt);do
 dig $sub.inlanefreight.htb @10.129.14.128 |
 grep -v ';\|SOA' |
 sed -r '/^\s*$/d' |
 grep $sub |
 tee -a subdomains.txt;
done
#use dnsenum for this purpose