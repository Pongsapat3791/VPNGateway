# ctf-ovpn — ตัวรับและตัวต่อ OpenVPN แบบ Split-Tunnel สำหรับ CTF Lab

เครื่องมือ Python แบบข้ามแพลตฟอร์ม (**Linux / WSL2 Kali / Windows**) สำหรับทั้งฝั่ง **OpenVPN Server** (ออกไฟล์ `.ovpn`) และฝั่ง **OpenVPN Client** (รับไฟล์ `.ovpn` จาก CTF Lab ใดก็ได้มาต่อใช้งาน) โดยบังคับโหมด **Split-Tunnel** เพื่อ:

- เชื่อมต่อแล้ว **ping เข้า CTF Lab และ VPN Gateway ได้**
- **ยังคุยกับวง LAN และอินเทอร์เน็ตเดิมของเครื่องได้ตามปกติ** (ไม่โดน `redirect-gateway` ยึด Default Gateway และไม่โดน DNS Hijack โดยค่าเริ่มต้น)
- ป้องกันสคริปต์อันตรายที่อาจฝังมากับไฟล์ `.ovpn` (`up`, `down`, `plugin`, `script-security` ฯลฯ)
- สร้าง PKI (CA, Server/Client ECDSA P-256 certs, `tls-crypt`, `crl.pem`) ด้วย Python `cryptography` โดยไม่ต้องลง `easy-rsa`

---

## โครงสร้างโปรเจกต์

```text
ctf-ovpn/
├── ctf_ovpn.py          # สคริปต์รันตรง: python ctf_ovpn.py ...
├── pyproject.toml       # ติดตั้งเป็นคำสั่ง `ctf-ovpn` ได้ด้วย pip install -e .
├── ctf_ovpn/
│   ├── cli.py           # CLI หลัก (server / client / doctor / ping)
│   ├── pki.py           # จัดการ CA, certs, CRL, tls-crypt static key
│   ├── server.py        # สร้าง server.conf, ออก .ovpn, firewall/NAT Linux, helper Windows
│   ├── client.py        # sanitize .ovpn (Split-Tunnel + ตัด hook + ตรวจ LAN ชน), connect + ping check
│   ├── network.py       # ตรวจจับ LAN/Gateway/WSL/OpenVPN, เช็ค subnet overlap, ping
│   └── doctor.py        # ตรวจสอบความพร้อมของเครื่อง, PKI, .ovpn และ ping
└── tests/               # Unit tests (unittest)
```

---

## ความต้องการและการติดตั้ง

1. **Python 3.10+** และแพ็กเกจ `cryptography>=42.0`
   ```bash
   pip install cryptography
   # (ตัวเลือก) ติดตั้งเป็นคำสั่ง ctf-ovpn
   pip install -e .
   ```
2. **OpenVPN** (เวอร์ชันแนะนำ **2.5+** หรือ **2.6+** / OpenVPN Connect 3.x)
   - **Debian / Ubuntu / Kali (รวม WSL2):**
     ```bash
     sudo apt update && sudo apt install -y openvpn iptables
     ```
   - **Windows:**
     - สำหรับ CLI (`client connect`): ติดตั้ง **OpenVPN Community Edition** (จะได้ `C:\Program Files\OpenVPN\bin\openvpn.exe`)
     - สำหรับ GUI: สามารถใช้ `ctf-ovpn client prepare` แล้วนำไฟล์ `*-split.ovpn` ไป Import เข้า **OpenVPN GUI** หรือ **OpenVPN Connect** ได้ทันที

> หมายเหตุ: หากไม่ได้ติดตั้งแบบ `pip install -e .` สามารถแทนคำสั่ง `ctf-ovpn` ด้วย `python ctf_ovpn.py` (Windows), `python3 ctf_ovpn.py` (Linux/WSL2) หรือ `.\dist\ctf-ovpn.exe` (Windows Standalone EXE) ได้ทุกคำสั่ง

### ใช้งานแบบ GUI สวยงาม & `.exe` บน Windows (ไม่ต้องลง Python)

- **เปิดหน้าต่างโปรแกรม GUI (แนะนำสำหรับผู้ใช้ทั่วไป):** ดับเบิลคลิก `dist\VPNGateway.exe` (ไม่มีหน้าต่าง CMD ดำรบกวน)
  - มี **แผนภาพ Split-Tunnel แบบสด (SVG Topology)** แสดงเส้นทางแยก `LAN / Internet` กับ `CTF Lab Subnet`
  - สลับภาษา **TH / EN** ได้ทันทีในคลิกเดียว
  - ลากไฟล์ `.ovpn` มาวางเพื่อตรวจ `redirect-gateway`, script hooks, DNS และปัญหา IP ชนวง LAN ทันที พร้อมบันทึก `*-split.ovpn` หรือเชื่อมต่อและดู **Live Console Log**
  - จัดการ **OpenVPN Server / PKI / ออกไฟล์ `.ovpn` / Revoke (CRL)**, **Ping Matrix** และ **Doctor** พร้อมปุ่มคัดลอกคำสั่งแก้ไข
  - บน Linux/WSL2 เปิด GUI เดียวกันได้ด้วย `python3 ctf_ovpn.py gui`
- **ใช้งานผ่าน CLI Console:** ไฟล์ `dist\ctf-ovpn.exe` (รองรับทุกคำสั่ง CLI, เมนูโต้ตอบเมื่อดับเบิลคลิก และ `ctf-ovpn.exe gui`)
- หากต้องการสร้างทั้ง `ctf-ovpn.exe` และ `VPNGateway.exe` ใหม่เอง:
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\build-exe.ps1
  ```

---

## 1) ฝั่ง OpenVPN Server (สร้างตัวรับ VPN และออกไฟล์ `.ovpn`)

> แนะนำให้รันตัว **Server** บน **Linux VM / Server / WSL2** เพราะจัดการ `tun`, IP forwarding, ICMP และ `iptables` NAT ได้อัตโนมัติและเสถียรที่สุด (บน Windows ยังใช้ `init` และ `add-client` สร้าง config/PKI/ไฟล์ `.ovpn` ได้ และมีสคริปต์ `scripts/setup-windows-server.ps1` เป็นตัวช่วย)

### 1.1 สร้าง Server, PKI และ Firewall Scripts

```bash
python3 ctf_ovpn.py server init \
  --dir ./vpn-server \
  --host <PUBLIC_OR_LAN_IP_OR_DOMAIN> \
  --port 1194 \
  --proto udp \
  --vpn-subnet 10.8.0.0/24 \
  --lab-cidr 10.10.0.0/16 \
  --interface eth0
```

- ใส่ `--lab-cidr` ซ้ำได้หลายครั้ง เช่น `--lab-cidr 10.10.0.0/16 --lab-cidr 172.20.0.0/24`
- **ไม่มี** การ `push "redirect-gateway"` ดังนั้นฝั่ง Client จะไม่เสียการเชื่อมต่อวง LAN และอินเทอร์เน็ต
- ค่าเริ่มต้นเปิด **NAT (`MASQUERADE`)** เพื่อให้ Client ping เข้าเครื่องใน CTF Lab ได้ทันทีโดยไม่ต้องแก้ static route บนเครื่อง Lab ทุกเครื่อง
  - ถ้าต้องการปิด NAT (เช่น Lab router มี static route กลับไป `10.8.0.0/24` อยู่แล้ว) ให้เพิ่ม `--no-nat`
- ค่าเริ่มต้น **แยก Client ออกจากกัน** (เหมาะกับงาน CTF) ถ้าต้องการให้ผู้เล่น ping หากันเองได้ ให้เพิ่ม `--client-to-client`
- ถ้ามีเครื่องที่ใช้ OpenVPN แบบ RSA ให้เพิ่ม `--key-type rsa`

### 1.2 ออกไฟล์ `.ovpn` ให้ผู้เล่น / Client

```bash
# ออกไฟล์ปกติ
python3 ctf_ovpn.py server add-client player1 --dir ./vpn-server

# หรือกำหนด IP คงที่ในวง VPN (ผ่าน CCD)
python3 ctf_ovpn.py server add-client player1 --dir ./vpn-server --ip 10.8.0.10
```

ไฟล์ที่ได้จะอยู่ที่ `./vpn-server/clients-ovpn/player1.ovpn` (เป็นไฟล์เดียวจบ มี `<ca>`, `<cert>`, `<key>`, `<tls-crypt>` และ `pull-filter` ป้องกัน `redirect-gateway` ในตัว และกำหนดสิทธิ์ไฟล์เป็น `0600` บน Linux)

### 1.3 จัดการ Client และเริ่ม/หยุด Server

```bash
# ดูรายชื่อ certificate ที่ออกไปแล้ว
python3 ctf_ovpn.py server list-clients --dir ./vpn-server

# เพิกถอนสิทธิ์ (อัปเดต crl.pem ทันที + ลบไฟล์ .ovpn และ CCD)
python3 ctf_ovpn.py server revoke player1 --dir ./vpn-server

# เริ่ม Server (Linux: เปิด ip_forward, ปรับ rp_filter เป็น loose หากเป็น strict, และตั้ง chain CTF_OVPN_* ให้อัตโนมัติ)
sudo python3 ctf_ovpn.py server start --dir ./vpn-server

# หรือรันเบื้องหลัง (daemon)
sudo python3 ctf_ovpn.py server start --dir ./vpn-server --daemon
sudo python3 ctf_ovpn.py server status --dir ./vpn-server
sudo python3 ctf_ovpn.py server stop --dir ./vpn-server

# จัดการ firewall rules แยก (ลบเฉพาะ chain CTF_OVPN_* ไม่แตะกฎเดิมของเครื่อง)
sudo python3 ctf_ovpn.py server firewall apply --dir ./vpn-server
sudo python3 ctf_ovpn.py server firewall remove --dir ./vpn-server
```

---

## 2) ฝั่ง Client (รับไฟล์ `.ovpn` มาต่อแบบไม่ตัดวง LAN)

ใช้ได้ทั้งกับไฟล์ `.ovpn` ที่สร้างจาก Server ด้านบน และไฟล์ `.ovpn` จาก CTF Lab ภายนอก (เช่น Hack The Box, TryHackMe, OffSec หรือ Lab ของอาจารย์/ทีม) — **ไม่เคยแก้ไขไฟล์ `.ovpn` ต้นฉบับ**

### 2.1 เตรียมไฟล์ Split-Tunnel สำหรับ CLI หรือ GUI (OpenVPN GUI / Connect)

```bash
python ctf_ovpn.py client prepare mylab.ovpn -o mylab-split.ovpn
```

ตัวเลือกเสริมที่ใช้บ่อย:
- `--lab-cidr 10.10.0.0/16` เพิ่ม route เข้าวง Lab ผ่าน VPN (ใช้ซ้ำได้)
- `--keep-lan-cidr 10.20.0.0/16` บังคับให้ subnet อื่นในออฟฟิศ/Lab ภายในออกทาง Physical LAN Gateway เดิม (`net_gateway`)
- `--no-pull-routes` ไม่รับ route จาก server เลย (ใช้คู่กับ `--lab-cidr`)
- `--use-vpn-dns` ยอมรับ DNS ที่ VPN push มา (ค่าเริ่มต้นจะบล็อกเพื่อไม่ให้ DNS บ้าน/ออฟฟิศพัง)
- `--allow-scripts` อนุญาต directive ประเภท script/plugin (ค่าเริ่มต้นจะตัดออกเพื่อความปลอดภัย)

### 2.2 เชื่อมต่อ + ตรวจสอบ Gateway, LAN ping และ CTF target ping อัตโนมัติ

**Linux / WSL2 Kali:**
```bash
sudo python3 ctf_ovpn.py client connect mylab.ovpn --ping-target 10.8.0.1 --ping-target 10.10.10.10
```

**Windows (เปิด PowerShell/Terminal แบบ Administrator):**
```powershell
python ctf_ovpn.py client connect mylab.ovpn --ping-target 10.8.0.1 --ping-target 10.10.10.10
```

**ทดสอบตรวจไฟล์และดูคำสั่งโดยยังไม่เชื่อมต่อจริง (`--dry-run` ไม่ต้องใช้ Admin/sudo):**
```bash
python ctf_ovpn.py client connect mylab.ovpn --dry-run
```

เมื่อเชื่อมต่อสำเร็จ (`Initialization Sequence Completed`) สคริปต์จะตรวจสอบให้อัตโนมัติว่า:
1. Default Gateway เดิมไม่เปลี่ยนไปเป็น `tun`
2. ยัง `ping` กลับหา LAN Gateway ได้ปกติ
3. `ping` หาทุก IP ที่ระบุใน `--ping-target` ได้หรือไม่
4. มี route ที่ server push มาชนกับวง LAN ของเครื่องหรือไม่

---

## 3) ตรวจปัญหาและเช็ค ping

```bash
# ตรวจความพร้อมของเครื่อง (OpenVPN, /dev/net/tun, ip_forward, rp_filter, firewall, LAN, overlap)
python ctf_ovpn.py doctor --ovpn mylab.ovpn --server-dir ./vpn-server

# ทดสอบ ping LAN gateway + เป้าหมายใน CTF Lab
python ctf_ovpn.py ping --lan 10.8.0.1 10.10.10.10
```

---

## แก้ปัญหาที่พบบ่อย (Troubleshooting)

1. **ต่อ VPN ได้แล้ว แต่ `ping` ไม่ผ่าน (Windows)**
   - Adapter ของ OpenVPN (TAP/Wintun) มักถูกจัดเป็นโปรไฟล์ **Public** ซึ่ง Windows Defender Firewall บล็อก ICMPv4 ขาเข้าโดยค่าเริ่มต้น
   - อนุญาตเฉพาะ ICMP Echo จากวง VPN/Lab (รันใน PowerShell Admin):
     ```powershell
     New-NetFirewallRule -DisplayName "CTF-OVPN ICMPv4" -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -RemoteAddress "10.8.0.0/24","10.10.0.0/16"
     ```
2. **ต่อ VPN แล้วคุยกับวง LAN ไม่ได้**
   - ตรวจด้วย `python ctf_ovpn.py doctor --ovpn mylab.ovpn` ว่ามี `SUBNET OVERLAP` หรือไม่ (เช่น LAN บ้านเป็น `10.0.0.0/24` หรือ `192.168.1.0/24` แล้วชนกับวง VPN/Lab)
   - หากใช้ไฟล์จาก Server ของตัวเอง ให้เลือก `--vpn-subnet` ที่ไม่ชน เช่น `10.8.0.0/24` หรือ `10.99.0.0/24`
   - หากมี VLAN ภายในที่ไม่ได้ต่อตรง (on-link) แต่ต้องวิ่งผ่าน Router LAN ให้เพิ่ม `--keep-lan-cidr <subnet>`
3. **ใช้ Reverse Shell จากเครื่อง CTF Lab กลับมาหาเครื่อง Client**
   - การใช้ NAT (`MASQUERADE`) ทำให้ **ping/HTTP/SSH จาก Client ไป Lab** ทำงานได้ทันทีโดยไม่ต้องตั้ง route เพิ่ม
   - แต่ถ้าเครื่อง Lab ต้องเชื่อมต่อกลับมายัง VPN IP ของ Client (เช่น `10.8.0.10`) เครื่อง Lab หรือ Lab Router ต้องมี route ไป `10.8.0.0/24` ชี้กลับมาที่ IP ของ OpenVPN Server (หรือใช้เครื่อง OpenVPN Server เป็น default gateway ของวง Lab)
4. **WSL2 (`kali-linux`)**
   - ตรวจว่ามี `/dev/net/tun` ด้วย `ctf-ovpn doctor`
   - หากเชื่อมต่อ OpenVPN บน Windows แทน WSL2 Traffic ของ Kali WSL2 จะวิ่งตาม routing ของ Windows host; แต่ถ้าต้องการจัดการ `tun0` และสแกนผ่าน `tun0` โดยตรงใน Kali แนะนำให้รัน `sudo python3 ctf_ovpn.py client connect ...` ภายใน WSL2 `kali-linux`
5. **รัน OpenVPN Server บน Windows**
   - ต้องติดตั้ง **OpenVPN Community Edition** พร้อม **TAP-Windows6**, รัน PowerShell แบบ Administrator, เปิดพอร์ต VPN/ICMP และตั้ง `IPEnableRouter = 1` (รีบูต 1 ครั้ง) หากต้อง forward ข้าม subnet — ดูคำสั่งตัวอย่างใน `vpn-server/scripts/setup-windows-server.ps1`

---

## รัน Unit Tests

```bash
python -m unittest discover -s tests -v
```
