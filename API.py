from scapy.all import *
from mac_vendor_lookup import MacLookup, VendorNotFoundError, InvalidMacError
from enum import Enum

ARP_TYPE = 2054
ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0

DEFAULT_LINUX_PING = bytes.fromhex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637")
DEFAULT_WINDOWS_PING = bytes.fromhex("6162636465666768696a6b6c6d6e6f7071727374757677616263646566676869")

class AnalyzeNetwork:

    class EOL(Enum):
        ONELINE = -1
        MIX = 0
        CRLF = 1
        LF = 2
        CR = 3

    class PING(Enum):
        UNKNOWN = -1
        MIX = 0
        WINDOWS = 1
        LINUX = 2

    @staticmethod
    def get_vendor(mac):
        try:
            return MacLookup().lookup(mac)
        except VendorNotFoundError, InvalidMacError:
            return "UNKNOWN"

    @staticmethod
    def parse_mac(mac):
        return mac.lower()

    @staticmethod
    def analyze_raw_eol(data):
        if len(data) == 56 and data[16:] == DEFAULT_LINUX_PING:
            return AnalyzeNetwork.EOL.ONELINE

        if b"\r\n" in data:
            return AnalyzeNetwork.EOL.CRLF
        elif (b"\r" in data) and (b"\n" in data):
            return AnalyzeNetwork.EOL.MIX
        elif b"\n" in data:
            return AnalyzeNetwork.EOL.LF
        elif b"\r" in data:
            return AnalyzeNetwork.EOL.CR
        else:
            return AnalyzeNetwork.EOL.ONELINE

    def analyze_arps(self):
        for packet in self.packets:
            if (Ether in packet) and packet[Ether].type == ARP_TYPE:
                self.mac_ip_dict[packet[Ether].src] = packet[ARP].psrc

    def analyze_pings(self):
        for packet in self.packets:
            if ICMP not in packet:
                continue

            self.mac_ip_dict[packet[Ether].src] = packet[IP].src
            self.mac_ip_dict[packet[Ether].dst] = packet[IP].dst



    def _is_mac_in_info(self, mac_addr):
        for entry in self.info:
            if entry["MAC"] == mac_addr:
                return True
        return False 

    def get_mac_in_info(self, mac_addr):
        for i in range(len(self.info)):
            if self.info[i]["MAC"] == mac_addr:
                return i

    @staticmethod
    def match_ping_type(data):

        if data == DEFAULT_WINDOWS_PING:
            return AnalyzeNetwork.PING.WINDOWS
        elif len(data) == 56 and data[16:] == DEFAULT_LINUX_PING:
            return AnalyzeNetwork.PING.LINUX
        else:
            return AnalyzeNetwork.PING.UNKNOWN

    def update_info_entry(self, packet, mac_addr):
        mac_index = self.get_mac_in_info(mac_addr)

        if IP in packet:
            self.info[mac_index]["TTLs"].add(packet[IP].ttl)

        if ICMP in packet and Raw in packet and packet[ICMP].type == ICMP_ECHO_REQUEST:
            eol = self.analyze_raw_eol(packet[Raw].load)
            
            if (eol != AnalyzeNetwork.EOL.ONELINE):
                if self.info[mac_index]["EOL"] == AnalyzeNetwork.EOL.ONELINE:
                    self.info[mac_index]["EOL"] = eol
                elif eol != self.info[mac_index]["EOL"]:
                    self.info[mac_index]["EOL"] = AnalyzeNetwork.EOL.MIX

            ping_type = self.match_ping_type(packet[Raw].load)
            if (ping_type == AnalyzeNetwork.PING.WINDOWS) or (ping_type == AnalyzeNetwork.PING.LINUX):
                if self.info[mac_index]["PING_TYPE"] == AnalyzeNetwork.PING.UNKNOWN:
                    self.info[mac_index]["PING_TYPE"] = ping_type
                elif self.info[mac_index]["PING_TYPE"] != ping_type:
                    self.info[mac_index]["PING_TYPE"] = AnalyzeNetwork.PING.MIX

    """ populates self.info """
    def packets_to_dict(self):
        for packet in self.packets:
            if Ether not in packet:
                continue

            src_mac = packet[Ether].src

            if self._is_mac_in_info(src_mac):
                self.update_info_entry(packet, src_mac)
                continue

            ip = "UNKNOWN"
            if src_mac in self.mac_ip_dict:
                ip = self.mac_ip_dict[src_mac]

            ttls = set()
            if IP in packet:
                ttls.add(packet[IP].ttl)

            eol = AnalyzeNetwork.EOL.ONELINE
            ping_type = AnalyzeNetwork.PING.UNKNOWN
            if ICMP in packet and Raw in packet and packet[ICMP].type == ICMP_ECHO_REQUEST:
                eol = self.analyze_raw_eol(packet[Raw].load)
                ping_type = self.match_ping_type(packet[Raw].load)
            
            self.info.append({"MAC": src_mac, "IP": ip, "VENDOR": self.get_vendor(src_mac), "TTLs": ttls, "EOL": eol, "PING_TYPE": ping_type})




    def __init__(self, pcap_path):
        """
        pcap_path (string): path to a pcap file
        """

        self.packets = rdpcap(pcap_path)
        
        self.mac_ip_dict = {}
        self.analyze_arps()
        self.analyze_pings()

        self.info = []
        self.packets_to_dict()

    def get_ips(self):
        """returns a list of ip addresses (strings) that appear in the pcap"""
        result = set()
        for entry in self.mac_ip_dict.values():
            result.add(entry)

        return list(result)

    def get_macs(self):
        """returns a list of MAC addresses (strings) that appear in the pcap"""
        result = set()
        for packet in self.packets:
            if Ether in packet:
                result.add(packet[Ether].src)
                result.add(packet[Ether].dst)

        return list(result)

    def get_info_by_mac(self, mac):
        mac = self.parse_mac(mac)

        """returns a dict with all information about the device with given MAC address"""
        if mac in self.get_macs():
            for entry in self.info:
                if entry["MAC"] == mac:
                    return entry
        else:
            return {"MAC": mac, "IP": "UNKNOWN", "VENDOR": self.get_vendor(mac), "TTLs": set(), "EOL": AnalyzeNetwork.EOL.ONELINE, "PING_TYPE": AnalyzeNetwork.PING.UNKNOWN}

    def search_ip(self, ip):
        result = "UNKNOWN"

        for mac in self.mac_ip_dict.keys():
            if self.mac_ip_dict[mac] == ip:
                result = mac

        return result

    def get_info_by_ip(self, ip):
        """returns a dict with all information about the device with given IP address"""
        mac = self.search_ip(ip)

        if mac == "UNKNOWN":
            return {"MAC": "UNKNOWN", "IP": ip, "VENDOR": "UNKNOWN", "TTLs": set(), "EOL": AnalyzeNetwork.EOL.ONELINE, "PING_TYPE": AnalyzeNetwork.PING.UNKNOWN}
        else:
            return self.get_info_by_mac(mac)

    def get_info(self):
        """returns a list of dicts with information about every device in the pcap"""
        return self.info

    def __repr__(self):
        return self.get_info()

    def __str__(self):
        return self.get_info()

    def guess_os(self, device_info):
        OSes = ["Linux", "Windows", "macOS", "iOS"]
        if device_info["VENDOR"] == "Apple, Inc." or device_info["EOL"] == AnalyzeNetwork.EOL.CR:
            return ["iOS", "macOs"]

        if device_info["EOL"] == AnalyzeNetwork.EOL.CRLF or device_info["PING_TYPE"] == AnalyzeNetwork.PING.LINUX:
            return "Linux"

        if device_info["TTLs"] == {128} or device_info["EOL"] == AnalyzeNetwork.EOL.LF or device_info["PING_TYPE"] == AnalyzeNetwork.PING.WINDOWS:
            return "Windows"
        
        elif device_info["TTLs"] == {64}:
            OSes.remove("Windows")

        return OSes
