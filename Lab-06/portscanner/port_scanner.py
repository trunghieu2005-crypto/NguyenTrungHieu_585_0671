from scapy.all import *
import socket

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3389]

def scan_common_ports(target_domain, timeout=2):
    open_ports = []
    try:
        target_ip = socket.gethostbyname(target_domain)
    except socket.gaierror:
        print(f"Error: Could not resolve domain {target_domain}")
        return open_ports

    for port in COMMON_PORTS:
        # Gửi gói tin SYN (flags="S")
        response = sr1(IP(dst=target_ip)/TCP(dport=port, flags="S"), timeout=timeout, verbose=0)
        
        if response and response.haslayer(TCP):
            # Kiểm tra flag SYN-ACK (0x12)
            if response[TCP].flags == 0x12:
                open_ports.append(port)
                # Gửi gói tin RST để đóng kết nối ngay lập tức
                send(IP(dst=target_ip)/TCP(dport=port, flags="R"), verbose=0)
                
    return open_ports

def main():
    target_domain = input("Enter the target domain: ")
    open_ports = scan_common_ports(target_domain)
    
    if open_ports:
        print(f"Open common ports: {open_ports}")
    else:
        print("No open common ports found.")

if __name__ == "__main__":
    main()