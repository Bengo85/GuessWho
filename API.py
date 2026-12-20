from scapy.all import *
from mac_vendor_lookup import MacLookup, VendorNotFoundError

ARP_TYPE = 2054
ARP_QUERY_TYPE = 1
ARP_REPLY_TYPE = 2

class AnalyzeNetwork:
    @staticmethod
    def get_vendor(mac):
        try:
            vendor = MacLookup().lookup(mac)
            return vendor
        except VendorNotFoundError:
            return "UNKNOWN"

    def analyze_arps(self):
        for packet in self.packets:
            if packet[Ether] != None and packet[Ether].type == ARP_TYPE:
                self.mac_ip_dict[packet[Ether].src] = packet[ARP].psrc

    def _is_mac_in_info(self, mac_addr):
        for entry in self.info:
            if entry["MAC"] == mac_addr:
                return True
        return False

    """ populates self.info
        Should be called after self.analyze_arps() """
    def packets_to_dict(self):
        for packet in self.packets:
            if packet[Ether] == None:
                continue

            src_mac = packet[Ether].src
            if self._is_mac_in_info(src_mac):
                continue

            ip = "UNKOWN"
            if src_mac in self.mac_ip_dict:
                ip = self.mac_ip_dict[src_mac]

            self.info.append({"MAC": src_mac, "IP": ip, "VENDOR": self.get_vendor(src_mac)})

    def __init__(self, pcap_path):
        """
        pcap_path (string): path to a pcap file
        """

        self.packets = rdpcap(pcap_path)
        
        self.mac_ip_dict = {}
        self.analyze_arps()

        self.info = []
        self.packets_to_dict()

    def get_ips(self):
        """returns a list of ip addresses (strings) that appear in the pcap"""
        raise NotImplementedError

    def get_macs(self):
        """returns a list of MAC addresses (strings) that appear in the pcap"""
        raise NotImplementedError

    def get_info_by_mac(self, mac):
        """returns a dict with all information about the device with given MAC address"""
        raise NotImplementedError

    def get_info_by_ip(self, ip):
        """returns a dict with all information about the device with given IP address"""
        raise NotImplementedError

    def get_info(self):
        """returns a list of dicts with information about every device in the pcap"""
        return self.info

    def __repr__(self):
        raise NotImplementedError

    def __str__(self):
        raise NotImplementedError