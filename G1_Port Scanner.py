import socket
import nmap
import sys
import re
import ipaddress

def scan_tcp(target,ports):                                                                                   #for scanning open tcp ports
    print(f"-----Starting TCP scan on {target}...")
    open_ports=list()                                                                                               #list of open tcp ports
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.5)
                result=s.connect_ex((target,port))
                if result==0:
                    print(f"[+] TCP port {port} is open")                                                   #tcp port is open if target gets connected to port
                    open_ports.append(port)                                                                  #open tcp port added to list
        except Exception as e:
            print(f"[-] Error while scanning port {port}: {e}")
    if len(open_ports)==0:                                                                                      #if no open ports, then list is empty
        print("No open TCP ports found!")
    return open_ports

def scan_udp(target,ports):                                                                                 #for scanning open udp ports
    print(f"\n------Starting UDP scan on {target}...")
    nm=nmap.PortScanner()
    port_str=','.join(map(str,ports))
    nm.scan(hosts=target,arguments=f"-sU -p {port_str} --open")
    open_udp=list()                                                                                                 #list of open udp ports
    if target in nm.all_hosts():
        for port in nm[target]['udp']:
            state=nm[target]['udp'][port]['state']
            if state=='open':                                                                                         #is state is open, then udp port is open
                print(f"[+] UDP port {port} is open")
                open_udp.append(port)                                                                       #open udp port added to list
    if len(open_udp)==0:                                                                                        #if no open udp ports, then list is empty
        print("No open UDP ports found!")


def banner_grabbing(ip, port):                                                                             #to perform banner grabbing
    try:
        with socket.socket() as s:
            s.settimeout(3)
            s.connect((ip, port))
            if port in [80, 8080, 8000]:
                request = (
                "HEAD / HTTP/1.1\r\n"
                f"Host: {ip}\r\n"
                "User-Agent: Mozilla/5.0\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
                )
                s.sendall(request.encode())
            banner = s.recv(4096)                                                                               #banner received
            try:
                banner = banner.decode().strip()
            except UnicodeDecodeError:
                banner=banner.hex()
            print(f"[BANNER] {ip}:{port} -> {banner}\n")                                             #banner is displayed
            return banner
    except Exception as e:
        print(f"[ERROR] {ip}:{port} -> {e}")
        return None


def vulnerability_check(port,banner):                                                                    #vulnerability checker
    vulner=list()                                                                                                        #list of common vulnerabilties
    if 'openssh' in banner.lower():
        match = re.search(r'OpenSSH[_/](\d+\.\d+)', banner, re.IGNORECASE)    #for outdated OpenSSH  
        if match:
            version = match.group(1)
            if float(version) < 7.0:
                vulner.append(f"OpenSSH {version} is outdated (known CVEs in 6.x)")
                
    elif 'apache' in banner.lower():                                                                           #for outdated Apache
        match = re.search(r'Apache/2\.4\.(\d+)', banner)
        if match:
            subversion = int(match.group(1))
            if subversion < 25:
                vulner.append(f"Apache 2.4.{subversion} is outdated (consider upgrading)")

    elif port == 23 and 'login' in banner.lower():
        vulner.append("Telnet service detected — insecure by design")                 #telnet - unencrypted, insecure                       
    return vulner

def main():
    target=ipaddr
    common_ports=[21,22,23,25,53,80,110,139,143,443,445,3306,3389]

    print(f"\n-----Scanning target: {target}-----\n")
    tcp_openport=scan_tcp(target,common_ports)                                                #tcp port scan
    udp_openport=scan_udp(target,[53,69,161])                                                    #udp port scan

    print("\n------Grabbing banners and checking for vulnerabilities...")                #banner grabbing
    for port in tcp_openport:
        banner=banner_grabbing(target,port)
        if banner:
            vulner=vulnerability_check(port,banner)                                                   #vulnerability check
            for v in vulner:
                print(f"[!] [VULNERABLE] Port {port}: {v}\n")
    print(f"\n----------------SCAN COMPLETED--------------")                                   #end of scan

def check_ip(ip):                               
    try:
        ip_object=ipaddress.ip_address(ip)                                                              
        return str(ip_object)
    except ValueError:
        return socket.gethostbyname(ip)                                                                   #converts domain name to IP address

ip=input("Enter target to scan: ")                                                                           #to enter target IP address
if ip=='':
    print("No target IP found!")
    sys.exit(1)
ipaddr=check_ip(ip)

if __name__=="__main__":
    main()





