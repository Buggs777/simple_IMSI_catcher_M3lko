import subprocess
import socket
import time
from scapy.all import sniff, UDP, Raw
import sys
import os

imsi_list = []
freq = os.environ.get("GSM_FREQ")
gain = "40"

MCC_MAPPING = {"208": "France", "206": "Belgique", "228": "Suisse", "262": "Allemagne", "234": "Royaume-Uni", "214": "Espagne", "222": "Italie", "204": "Pays-Bas", 
"260": "Pologne", "268": "Portugal", "272": "Irlande", "232": "Autriche", "202": "Grèce", "244": "Finlande", "240": "Suède", "242": "Norvège", "238": "Danemark", 
"286": "Turquie", "250": "Russie", "255": "Ukraine", "310": "États-Unis", "311": "États-Unis", "312": "États-Unis", "313": "États-Unis", "302": "Canada", "334": "Mexique", 
"724": "Brésil", "722": "Argentine", "730": "Chili", "732": "Colombie", "740": "Équateur", "744": "Paraguay", "748": "Uruguay", "714": "Panama", "602": "Égypte", 
"603": "Algérie", "604": "Maroc", "605": "Tunisie", "612": "Sénégal", "613": "Mauritanie", "614": "Mali", "618": "Guinée", "619": "Sierra Leone", "620": "Ghana", 
"621": "Nigéria", "624": "Cameroun", "630": "Congo (RDC)", "639": "Kenya", "641": "Ouganda", "655": "Afrique du Sud", "611": "Guinée-Bissau", "404": "Inde", "405": "Inde", 
"460": "Chine", "440": "Japon", "450": "Corée du Sud", "505": "Australie", "530": "Nouvelle-Zélande", "420": "Arabie Saoudite", "424": "Émirats Arabes Unis", 
"410": "Pakistan", "413": "Sri Lanka", "520": "Thaïlande", "525": "Singapour", "510": "Indonésie", "515": "Philippines"}

MNC_MAPPING = {"20801": "Orange France","20802": "Orange France","20810": "SFR","20811": "SFR (Femtocell)","20813": "SFR","20815": "Free Mobile","20816": "Free Mobile ","20820": "Bouygues Telecom ", "20888": "Bouygues Telecom","20803": "MobiquiThings (M2M / Full MVNO)",
"20804": "Netcom Group / Sisteer","20805": "Globalstar Europe (Satellite)","20806": "Globalstar Europe (Satellite)","20807": "Globalstar Europe (Satellite)","20808": "Completel ",
"20809": "Neuf Cegetel ","20812": "Truphone / TP France operations","20814": "SNCF / Réseau privé GSM-R","20817": "Legos (Full MVNO)","20822": "Transatel (MVNE/Full MVNO)","20823": "Omea Telecom / Virgin Mobile",
"20824": "MobiquiThings","20825": "Lycamobile / GT-Mobile","20826": "Euro-Information Telecom (NRJ, Auchan Mobile)","20827": "Coriolis Télécom","20829": "Cubic Telecom France","20830": "Syma Mobile","20831": "Vectone Mobile / Mundio",
"20838": "Lebara France","20882": "Association Plate-forme Telecom","20892": "Association Plate-forme Telecom","20893": "Thales Communications","20600": "Proximus","20601": "Proximus","20602": "Infrabel ",
"20603": "Citymesh Connect","20605": "Telenet (BASE)","20610": "Orange Belgium","20612": "DIGI Belgium","20620": "Telenet (BASE)","22801": "Swisscom","22802": "Sunrise","22803": "Salt Mobile","22808": "Tele2","22850": "Réseau Militaire Suisse",
"22851": "CFF / SBB ", "60501": "Tunisie Télécom", "60502": "Ooredoo Tunisie", "60503": "Orange Tunisie", "310260": "T-Mobile USA", "310410": "AT&T Mobility", "311480": "Verizon Wireless", "310120": "Sprint", "310026": "T-Mobile USA", 
"310170": "AT&T Mobility", "310560": "AT&T Mobility", "310995": "U.S. Cellular", "311220": "Verizon Wireless", "310230": "T-Mobile USA"} 
# on garde le mcc dans le mnc pour éviter les doublons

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
                    imsi_list.append(imsi_str)
                    try:
                        country, operator = imsi_details(imsi_str)
                    except:
                        country, operator = "Unknown", "Unknown"
                    print(f"IMSI found {imsi_str} | {country} | {operator}")
            return True
        return True
    return True

def imsi_details(imsi):
    country = MCC_MAPPING.get(imsi[:3])
    if not (operator := MNC_MAPPING.get(imsi[:5])):
        operator = MNC_MAPPING.get(imsi[:6])
    return country, operator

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
        terminate_listening(p)
    except Exception as e:
        print(e)
        terminate_listening(p)