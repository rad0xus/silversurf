#!/bin/bash

#check if nmap is there on the system
nmap_check=$(which nmap)
if [[ $nmap_check == "" ]]; then
    echo "nmap is not installed on the system, want to install?"
    read -p "install nmap to proceed [y/n] " response_local
    if [[ $response_local == "y" ]]; then
        sudo apt install nmap
    else 
        exit
    fi
fi

read -p "Enter ip addr: " ip_addr
sudo nmap -F "$ip_addr" | tee nmap_result.txt
python3 chain.py "$ip_addr"



