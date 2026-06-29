import subprocess
import socket
import time
from scapy.all import sniff, UDP, Raw
import sys
import os

freq = os.environ.get("GSM_FREQ")
imsi_list = []

gain = "40"
def launch_listening():
    # grgsm envoie de lui mm les packets sur 4729
    process = subprocess.Popen(
        ["grgsm_livemon", "-f", freq, "-g", gain, "--args", "rtl=0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    return process

def terminate_listening(process):
    process.terminate()
    return True


def capture_udp_packets(duration_seconds=500):
    UDP_IP = "127.0.0.1"
    UDP_PORT = 4729
    print(f"Started sniffing for {duration_seconds} seconds")
    try:
        sniff(iface="lo", filter=f"udp port {UDP_PORT}", prn=process_gsm_packet, store=0, timeout=duration_seconds)
    except Exception as e:
        print(e)
    return True
    
def process_gsm_packet(packet):
    if packet.haslayer(Raw):
        payload_bytes = packet[Raw].load
        send_to_storage(payload_bytes)

def send_to_storage(packet_gsmtap : bytes):
    data = packet_gsmtap
    signal_dbm = int.from_bytes(data[6:7], byteorder='big', signed=True)
    antenna_nbr = data[13]
    payload = data[16:]
    # Triage sur la structure LAPDm
    if payload[1] == 6: # protocol discriminator 6 pour Radio ressources:   
        if payload[2] == 0x21: #filtre par msg type | Paging Request Type 1
            identity_type = payload[5] & 0x07 # 3 bits de poids faibles de l'index 5
            if identity_type == 0x01: # c'est un imsi et pas un tmsi
                imsi_digits = []
                identity_len = payload[4]

                digit1 = (payload[5] & 0xF0) >> 4
                imsi_digits.append(str(digit1))
                start_index = 6
                end_index = 5 + identity_len
                
                for i in range(start_index, end_index):
                    if i >= len(payload): break
                    low_digit = payload[i] & 0x0F
                    high_digit = (payload[i] & 0xF0) >> 4
                    if low_digit < 10:
                        imsi_digits.append(str(low_digit))
                    if high_digit < 10:
                        imsi_digits.append(str(high_digit))
                
                imsi_str = "".join(imsi_digits)
                if imsi_str not in imsi_list:
                    print(f"Unique IMSI found ")
                    imsi_list.append(imsi_str)
            return True
        return True
    return True


if __name__ == "__main__":
    if len(sys.argv) > 1:
        try:
            duration_seconds = int(sys.argv[1])
        except:
            print("Error while parsing sniffing duration")
    else:
        duration_seconds = 500
    if not freq:
        print("Set a frequency with an os var GSM_FREQ")
        sys.exit()

    p = launch_listening()
    print("Listening launched")
    try: 
        time.sleep(3) # calibrage de GRGSM
        capture_udp_packets(duration_seconds)
        for i in imsi_list:
            print(i)
        terminate_listening(p)
    except Exception as e:
        print(e)
        terminate_listening(p)