"""A Python Pulumi program"""

from dotenv import load_dotenv
import pulumi
import random
import hashlib
import yaml
import pulumi_proxmoxve as proxmoxve
import pulumi_command as command

load_dotenv()

conn=""
bridges=[]
iptable_rules_file=""
header="""# pulumi generated iptables rules. do not touch :)
iptables -F FORWARD
iptables -t nat -F PREROUTING
iptables -t nat -F POSTROUTING
iptables -P FORWARD DROP
iptables -A FORWARD -d 10.0.0.0/8 -m state --state ESTABLISHED,RELATED -j ACCEPT
"""

def load_ssh_conn():
    global conn
    config = pulumi.Config()

    pve_ip = config.require("pveIp")
    user_name = config.require("userName")
    private_key = config.require("privateKey")

    conn = command.remote.ConnectionArgs(
        host = pve_ip,
        user = user_name,
        private_key = private_key
    )

def load_bridges():
    global bridges
    with open('../interfaces/bridges.yaml', 'r') as file:
        yaml_content = file.read()

    tmp = yaml.safe_load(yaml_content)
    bridges = tmp['bridges']

def load_files():
    load_bridges()

    global iptable_rules_file
    iptable_rules_file = open('iptable_rules.sh','w')
    

def find_bridge_bridge_address(bridge):
    global bridges
    for listed_bridge in bridges:
        if listed_bridge['name'] == bridge:
            return (listed_bridge['address'].split('/'))[0]
    return '192.168.1.66'

def build_iptable_rules_load_header():
    iptable_rules_file.write(header)

def reverse_bridge(bridge):
    if '-i' in bridge:
        return bridge.replace('-i','-o')
    if '-o' in bridge:
        return bridge.replace('-o','-i')
    if bridge == "": return ""
    return

def reverse_address(address):
    if '-s' in address:
        return address.replace('-s','-d')
    if '-d' in address:
        return address.replace('-d','-s')
    if address == "": return ""
    return


def build_iptable_rules(nats_files):
    build_iptable_rules_load_header()
    for nats_file in nats_files:
        nats_name=(nats_file.split('.'))[0]
        with open(nats_file, 'r') as file:
            yaml_content = file.read()

        nats_file = yaml.safe_load(yaml_content)

        for nat in nats_file['nats']:
            if 'type' not in nat.keys():
                iptable_rules_file.write(f"# {nats_name} : {nat['comment']}\n")
                for port in (nat['dport']).split(','):
                    iptable_rules_file.write(f"iptables -t nat -A POSTROUTING -s {nat['dnat_address']} -o {nat['source_bridge']} -j MASQUERADE\n")
                    iptable_rules_file.write(f"iptables -t nat -A PREROUTING -d {nat['destination']} -p {nat['protocol']} --dport {port} -j DNAT --to-destination {nat['dnat_address']}:{port}\n")
                    iptable_rules_file.write(f"iptables -A FORWARD -i {nat['source_bridge']} -o {nat['dnat_bridge']} -d {nat['dnat_address']} -p {nat['protocol']} --dport {port} -j ACCEPT\n")
                    iptable_rules_file.write(f"iptables -A FORWARD -o {nat['source_bridge']} -i {nat['dnat_bridge']} -s {nat['dnat_address']} -p {nat['protocol']} --sport {port} -j ACCEPT\n")
                    continue
            else:
                if nat['type'] == "snat":
                    iptable_rules_file.write(f"# {nats_name} : {nat['comment']}\n")
                    
                    input_bridge="" if nat['source_bridge'] == "all" else f"-i {nat['source_bridge']}"
                    output_bridge=f"-o {nat['dnat_bridge']}" if nat['dnat_bridge']!="" else ""

                    destination=""
                    if 'destination' in nat.keys():
                        destination=f" -d {nat['destination']}" if not nat['destination'].startswith("!") else f"! -d {nat['destination'].replace('!','')}"
                    
                    source=""
                    if 'source_address' in nat.keys():
                        source=f" -s {nat['source_address']}"

                    for port in (nat['dport']).split(','):
                        iptable_rules_file.write(f"iptables -t nat -A POSTROUTING {destination} {output_bridge} -p {nat['protocol']} --dport {port} -j MASQUERADE\n")
                        iptable_rules_file.write(f"iptables -A FORWARD {input_bridge} {source} {output_bridge} {destination} -p {nat['protocol']} --dport {port} -j ACCEPT\n")
                        input_bridge2=reverse_bridge(str(input_bridge))
                        output_bridge2=reverse_bridge(str(output_bridge))
                        source2=reverse_address(str(source))
                        destination2=reverse_address(str(destination))
                        iptable_rules_file.write(f"iptables -A FORWARD {input_bridge2} {source2} {output_bridge2} {destination2} -p {nat['protocol']} --sport {port} -j ACCEPT\n")

def register_assign_public_ips(nats_files):
    ip_add_commands=""
    sed_command_pre="sed -Ei '/post-up/d;"
    sed_command_post="' /etc/network/interfaces"
    sed_command_mid=""
    for nats_file in nats_files:
        nats_name=(nats_file.split('.'))[0]
        with open(nats_file, 'r') as file:
            yaml_content = file.read()

        nats_file = yaml.safe_load(yaml_content)
        
        #"s/(iface vmbr0.*)/\1\n------------cc c moi/g'"
        sub_sed_command=""
        for nat in nats_file['nats']:
            if 'type' in nat.keys() and nat['type']=='snat':
                continue
            if nat['destination'] in ip_add_commands:
                continue
            sub_command=f"ip addr add {nat['destination']} dev {nat['source_bridge']}"
            ip_add_commands+=f"ip a | grep -q 1.121 || {sub_command};"
            sub_sed_command+=f"\\n\\tpost-up {sub_command}"
        sed_command_mid+=f"s/(iface {nat['source_bridge']}.*)/\\1{sub_sed_command}/g;"
    sed_commands=sed_command_pre+sed_command_mid+sed_command_post
    return ip_add_commands,sed_commands
            

def unload_files():
    iptable_rules_file.close()

load_files()

## nats
nats_files=['00-global-rules.yaml','11-front-nats.yaml','20-mgmt-nats.yaml']
build_iptable_rules(nats_files)
ip_add_commands,sed_command=register_assign_public_ips(nats_files)
print(ip_add_commands)
print(sed_command)


unload_files()

load_ssh_conn()


file_hash = hashlib.sha256(open('iptable_rules.sh', 'rb').read()).hexdigest()

copy_file = command.remote.CopyToRemote('iptable_rules',
                                    source=pulumi.FileAsset("./iptable_rules.sh"),
                                    remote_path='/root/',
                                    connection=conn,
                                    triggers=[file_hash])

execute_file = command.remote.Command('iptable_rules_execution',
                                    connection=conn,
                                    create="chmod +x ./iptable_rules.sh; ./iptable_rules.sh; iptables-save > /etc/iptables/rules.v4", #; iptables -L FORWARD;")
                                    triggers=[file_hash])

ip_addr_add_command = command.remote.Command('ip_addr_add',
                                    connection=conn,
                                    create=ip_add_commands,
                                    triggers=[ip_add_commands])

sed_command_command = command.remote.Command('sed_command',
                                    connection=conn,
                                    create=sed_command,
                                    triggers=[sed_command])

pulumi.export('iptable_rules_execution',execute_file.stdout)
pulumi.export('ip_addr_add_command',ip_addr_add_command.stdout)
pulumi.export('sed_command_command',sed_command_command.stdout)


