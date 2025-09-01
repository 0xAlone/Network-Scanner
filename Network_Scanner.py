import scapy.layers.l2 as scapy
import scapy.all as scapy
import optparse
import re
def scan(ip):
    ip_filtered = re.search(r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\/(?:3[0-2]|[12]?[0-9]))?$",ip)
    if ip_filtered == None:
        print("[-] Please enter a valid IP address")
    else:
        arp_request = scapy.ARP(pdst=ip_filtered.group(0))
        broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
        arp_request_broadcast = broadcast / arp_request
        answered_list, unanswered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)
        client_list=[]
        for element in answered_list:
            client_dict = {"ip":element[1].psrc,"mac":element[1].hwsrc}
            client_list.append(client_dict)
        return client_list
def get_arguments():
    parser = optparse.OptionParser()
    parser.add_option("-i", "--ip", dest="IP_ADDRESS", help="IP Address for the scan")
    (options, arguments) = parser.parse_args()
    if not options.IP_ADDRESS:
        parser.error("[-] Please specify an IP address, use --help for more info.")
    else:
        return options

def print_result(result_list):
    print("----------------------------------\nIP\t\tMAC Address\n----------------------------------")
    for client in result_list:
        print(client["ip"]+"\t"+client["mac"]+"\n----------------------------------")

scan_result = scan(get_arguments().IP_ADDRESS)
print_result(scan_result)