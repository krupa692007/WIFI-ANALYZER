import subprocess
import os
import urllib.request
import qrcode
import customtkinter as ctk
from PIL import Image
from threading import Thread
import time

# Premium Dark Mode Theme configuration
ctk.set_appearance_mode("Dark")  
ctk.set_default_color_theme("blue")

class ModernWifiAnalyzer(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        self.title("PRO Wi-Fi Security Auditor & Live QR Portal")
        self.geometry("950x650")
        self.resizable(False, False)
        
        self.vendor_cache = {}
        self.raw_scan_data = ""
        self.connected_ssid = None
        self.is_airplane_mode = False
        
        # --- CONTROL LOGIC LOCKS ---
        self.alert_triggered_for = None 
        self.alert_active = False 

        # --- UI LAYOUT GENERATION ---
        self.grid_columnconfigure(0, weight=0) 
        self.grid_columnconfigure(1, weight=1) 
        self.grid_rowconfigure(0, weight=1)
        
        # Sidebar Frame Panel
        self.sidebar = ctk.CTkFrame(self, width=220, corner_radius=0, fg_color="#1e222b")
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        
        self.title_lbl = ctk.CTkLabel(self.sidebar, text="⚡ WI-FI AUDITOR", font=ctk.CTkFont(family="Arial", size=20, weight="bold"), text_color="#528bff")
        self.title_lbl.pack(pady=(30, 40), padx=20)
        
        self.qr_btn = ctk.CTkButton(self.sidebar, text="🔗 Share Connected (Ctrl+S)", font=ctk.CTkFont(size=13, weight="bold"), 
                                    fg_color="#2e7d32", hover_color="#1b5e20", height=40, command=self.ask_password_prompt)
        self.qr_btn.pack(pady=10, padx=20, fill="x")
        
        # English Shortcut Information Manual Block
        self.refresh_lbl = ctk.CTkLabel(self.sidebar, text="Status: Live Engine Active\nRefreshing: Every 3s\n\nShortcuts:\nCtrl + S : Share Wi-Fi\nEnter : Verify Admin", font=ctk.CTkFont(size=11), text_color="#7e8494", justify="left")
        self.refresh_lbl.pack(side="bottom", pady=25, padx=20)

        # Right Side Main Frame Dashboard
        self.dashboard = ctk.CTkFrame(self, corner_radius=15, fg_color="#14161a")
        self.dashboard.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")
        self.dashboard.grid_columnconfigure(0, weight=1)
        self.dashboard.grid_rowconfigure(1, weight=1)
        
        self.conn_status_card = ctk.CTkLabel(self.dashboard, text="Checking connected network details...", 
                                             font=ctk.CTkFont(size=14, weight="bold"), fg_color="#2b313c", height=45, corner_radius=8, text_color="#a8b2c1")
        self.conn_status_card.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="ew")
        
        self.textbox = ctk.CTkTextbox(self.dashboard, font=ctk.CTkFont(family="Consolas", size=13), fg_color="#1e222b", text_color="#abb2bf", border_width=1, border_color="#2b313c")
        self.textbox.grid(row=1, column=0, padx=20, pady=10, sticky="nsew")
        
        # --- SHORTCUT BINDING KEYMAP ---
        self.bind("<Control-s>", lambda event: self.ask_password_prompt())
        self.bind("<Control-S>", lambda event: self.ask_password_prompt())

        # Fast non-blocking threads start
        self.running = True
        Thread(target=self.instant_network_fetch_loop, daemon=True).start()
        Thread(target=self.ui_render_loop, daemon=True).start()

    def reset_alert_lock(self, win):
        win.destroy()
        self.alert_active = False

    def trigger_insecure_wifi_alert(self, ssid):
        """ Strict thread-safe single warning alert window translated to English """
        self.alert_active = True
        alert_win = ctk.CTkToplevel(self)
        alert_win.title("🚨 CRITICAL SECURITY WARNING")
        alert_win.geometry("450x230")
        alert_win.resizable(False, False)
        alert_win.attributes("-topmost", True) 
        alert_win.configure(fg_color="#1c1d22")
        
        alert_win.protocol("WM_DELETE_WINDOW", lambda: self.reset_alert_lock(alert_win))
        
        warn_lbl = ctk.CTkLabel(alert_win, text="🚨 INSECURE WI-FI DETECTED!", font=ctk.CTkFont(size=18, weight="bold"), text_color="#ff3333")
        warn_lbl.pack(pady=(25, 10))
        
        msg_text = f"Your PC just connected to an UNENCRYPTED network:\n👉 [ {ssid} ]\n\nHackers can intercept your traffic, passwords, and data.\nWe highly recommend disconnecting immediately!"
        msg_lbl = ctk.CTkLabel(alert_win, text=msg_text, font=ctk.CTkFont(size=12), text_color="#e5e5e5", justify="center")
        msg_lbl.pack(pady=10)
        
        ok_btn = ctk.CTkButton(alert_win, text="I Understand the Risk", fg_color="#ff3333", hover_color="#cc0000", font=ctk.CTkFont(weight="bold"), 
                               command=lambda: self.reset_alert_lock(alert_win))
        ok_btn.pack(pady=(15, 10))

    def check_wifi_hardware_status(self):
        try:
            out = subprocess.check_output(["netsh", "wlan", "show", "interfaces"], text=True, errors="ignore")
            if "Software Off" in out or "સૉફ્ટવેર બંધ" in out: return True
            radio_out = subprocess.check_output(["netsh", "wlan", "show", "radio"], text=True, errors="ignore")
            if "Radio status is OFF" in radio_out or "Software Off" in radio_out: return True
        except Exception: pass
        return False

    def get_connected_wifi_details(self):
        ssid, password = None, None
        try:
            if_out = subprocess.check_output(["netsh", "wlan", "show", "interfaces"], text=True, errors="ignore")
            for line in if_out.split('\n'):
                if "SSID" in line and "BSSID" not in line:
                    ssid = line.split(":")[1].strip()
                    break
            if ssid:
                prof_out = subprocess.check_output(["netsh", "wlan", "show", "profile", f"name={ssid}", "key=clear"], text=True, errors="ignore")
                for line in prof_out.split('\n'):
                    if "Key Content" in line or "કી સામગ્રી" in line:
                        password = line.split(":")[1].strip()
                        break
        except Exception: pass
        return ssid, password

    def ask_password_prompt(self):
        """ USER VERIFICATION WINDOW: Prompt admin to enter tool master password with auto-focus """
        if self.is_airplane_mode: return
        
        ssid, self.actual_password = self.get_connected_wifi_details()
        if not ssid: return

        if not self.actual_password or self.actual_password.strip() == "":
            self.show_blocked_window(ssid)
            return

        self.prompt_win = ctk.CTkToplevel(self)
        self.prompt_win.title("🔒 Admin Authorization")
        self.prompt_win.geometry("400x220")
        self.prompt_win.resizable(False, False)
        self.prompt_win.attributes("-topmost", True)
        self.prompt_win.configure(fg_color="#1c1d22")

        lbl_title = ctk.CTkLabel(self.prompt_win, text="Admin Security Authorization Required", font=ctk.CTkFont(size=14, weight="bold"), text_color="#528bff")
        lbl_title.pack(pady=(20, 5))
        
        lbl_sub = ctk.CTkLabel(self.prompt_win, text="Enter Master Key to compile QR payload structure", font=ctk.CTkFont(size=11), text_color="#7e8494")
        lbl_sub.pack(pady=(0, 10))

        self.pwd_entry = ctk.CTkEntry(self.prompt_win, width=260, placeholder_text="Enter Admin Password", show="*")
        self.pwd_entry.pack(pady=5)
        self.pwd_entry.focus()

        # ENTER KEY SHORTCUT BINDING
        self.pwd_entry.bind("<Return>", lambda event: self.validate_master_key(ssid))

        self.err_feedback = ctk.CTkLabel(self.prompt_win, text="", font=ctk.CTkFont(size=11))
        self.err_feedback.pack()

        verify_btn = ctk.CTkButton(self.prompt_win, text="Verify Master Key (Enter)", fg_color="#528bff", hover_color="#3a6ed8", font=ctk.CTkFont(weight="bold"),
                                   command=lambda: self.validate_master_key(ssid))
        verify_btn.pack(pady=(10, 15))

    def validate_master_key(self, ssid):
        entered_pwd = self.pwd_entry.get().strip()

        if entered_pwd == "admin123":
            self.prompt_win.destroy()
            self.show_secure_qr_portal(ssid, self.actual_password)
        else:
            self.err_feedback.configure(text="❌ Invalid Admin Password! Access Denied.", text_color="#ff3333")

    def show_blocked_window(self, ssid):
        block_win = ctk.CTkToplevel(self)
        block_win.title("🔒 QR CODE BLOCKED")
        block_win.geometry("450x200")
        block_win.resizable(False, False)
        block_win.attributes("-topmost", True)
        block_win.configure(fg_color="#1c1d22")
        
        lbl_title = ctk.CTkLabel(block_win, text="❌ INSECURE QR GENERATION BLOCKED", font=ctk.CTkFont(size=14, weight="bold"), text_color="#ff3333")
        lbl_title.pack(pady=20)
        
        lbl_desc = ctk.CTkLabel(block_win, text=f"The network '{ssid}' does not have a password.\nSharing an unencrypted Wi-Fi portal via QR is a security hazard.\nPlease configure a password on your router first!", font=ctk.CTkFont(size=12), text_color="#abb2bf")
        lbl_desc.pack(pady=10)

    def show_secure_qr_portal(self, ssid, password):
        qr_payload = f"WIFI:S:{ssid};T:WPA;P:{password};;"
        qr = qrcode.QRCode(version=1, box_size=8, border=2)
        qr.add_data(qr_payload)
        qr.make(fit=True)
        
        qr_img = qr.make_image(fill_color="black", back_color="white")
        qr_path = os.path.join(os.environ["TEMP"], "wifi_qr_temp.png")
        qr_img.save(qr_path)
        
        qr_win = ctk.CTkToplevel(self)
        qr_win.title("🔒 Secure QR Connection")
        qr_win.geometry("380x450")
        qr_win.resizable(False, False)
        qr_win.attributes("-topmost", True)
        
        lbl_info = ctk.CTkLabel(qr_win, text=f"Scan to Connect securely:\n👉 {ssid}", font=ctk.CTkFont(size=14, weight="bold"), text_color="#2e7d32")
        lbl_info.pack(pady=15)
        
        img = Image.open(qr_path)
        ctk_img = ctk.CTkImage(light_image=img, dark_image=img, size=(230, 230))
        lbl_img = ctk.CTkLabel(qr_win, image=ctk_img, text="")
        lbl_img.pack(pady=5)
        
        lbl_hint = ctk.CTkLabel(qr_win, text="🔒 Authorized WPA2 Encrypted QR Code", font=ctk.CTkFont(size=11, weight="bold"), text_color="#2e7d32")
        lbl_hint.pack(pady=10)

    def get_vendor_by_mac_fast(self, bssid):
        if not bssid or bssid == "Unknown": return "Generic Router"
        mac_clean = bssid.replace("-", ":").upper().strip()
        prefix = mac_clean[:8]
        if prefix in self.vendor_cache: return self.vendor_cache[prefix]
        
        local_db = {
            "A4:93:3F": "JioFiber", "48:2C:A0": "JioFiber", "BC:30:7D": "JioFiber",
            "B4:12:3D": "Airtel", "98:3F:9F": "Airtel", "5C:F9:DD": "Airtel"
        }
        if prefix in local_db:
            self.vendor_cache[prefix] = local_db[prefix]
            return local_db[prefix]
            
        return "Generic Router"

    def instant_network_fetch_loop(self):
        while self.running:
            try:
                self.is_airplane_mode = self.check_wifi_hardware_status()
                
                if self.is_airplane_mode:
                    self.connected_ssid = None
                    self.raw_scan_data = ""
                else:
                    self.connected_ssid = None
                    try:
                        if_out = subprocess.check_output(["netsh", "wlan", "show", "interfaces"], text=True, errors="ignore")
                        for line in if_out.split('\n'):
                            if "SSID" in line and "BSSID" not in line:
                                self.connected_ssid = line.split(":")[1].strip()
                    except Exception: pass

                    self.raw_scan_data = subprocess.check_output(["netsh", "wlan", "show", "networks", "mode=bssid"], text=True, errors="ignore")
            except Exception: pass
            time.sleep(2) 

    def ui_render_loop(self):
        while self.running:
            if self.is_airplane_mode:
                self.conn_status_card.configure(text="✈️ AEROPLANE MODE IS ON! Please disable it...", fg_color="#b71c1c", text_color="#ffffff")
                airplane_msg = "\n" * 5
                airplane_msg += " " * 15 + "=================================================\n"
                airplane_msg += " " * 15 + "          ⚠️ ALERT: AEROPLANE MODE IS ACTIVE!     \n"
                airplane_msg += " " * 15 + "=================================================\n\n"
                airplane_msg += " " * 18 + "Wireless radio networks have been completely disconnected.\n"
                airplane_msg += " " * 18 + "Please turn OFF Airplane Mode to refresh scans.\n"
                self.update_ui_textbox(airplane_msg)
                time.sleep(1)
                continue
                
            if not self.raw_scan_data:
                self.conn_status_card.configure(text="⚪ PC NOT CONNECTED TO ANY WI-FI", fg_color="#333333", text_color="#ffffff")
                self.update_ui_textbox(" [!] Waiting for range data network telemetry streams...")
                time.sleep(0.5)
                continue
                
            table_str = f" {'SSID (Wi-Fi Name)':<25} | {'Company Provider':<18} | {'Signal':<8} | {'Security Rating'}\n"
            table_str += "=" * 80 + "\n\n"
            
            current_ssid = "Unknown"
            current_auth = "Unknown"
            connected_is_open = False
            
            for line in self.raw_scan_data.split('\n'):
                line_strip = line.strip()
                if line_strip.startswith("SSID "):
                    parts = line_strip.split(':')
                    if len(parts) > 1: current_ssid = parts[1].strip() or "[Hidden]"
                elif "Authentication" in line_strip or "प्रमाણીકરણ" in line_strip:
                    parts = line_strip.split(':')
                    if len(parts) > 1: current_auth = parts[1].strip()
                elif "BSSID " in line_strip:
                    parts = line_strip.split(':', 1)
                    if len(parts) > 1:
                        bssid_val = parts[1].strip()
                        risk_text = "🔒 SECURE (WPA2)"
                        
                        if "Open" in current_auth or "None" in current_auth:
                            risk_text = "⚠️ VULNERABLE (No Pass)"
                            if current_ssid == self.connected_ssid:
                                connected_is_open = True
                            
                        is_curr = (current_ssid == self.connected_ssid)
                        
                        # Dynamic Connected Highlighting Text blocks
                        if is_curr:
                            row_ssid = f"⭐ {current_ssid[:11]} [CONNECTED]"
                            row_risk = "🚨 INSECURE CONNECTED!" if connected_is_open else "🟢 SAFE ACTIVE CONN"
                        else:
                            row_ssid = current_ssid[:24]
                            row_risk = risk_text
                        
                        vendor = self.get_vendor_by_mac_fast(bssid_val)
                        table_str += f" {row_ssid:<25} | {vendor:<18} | {'--':<8} | {row_risk}\n"
                        
                elif "Signal" in line_strip or "સિગ્નલ" in line_strip:
                    parts = line_strip.split(':')
                    if len(parts) > 1:
                        lines_arr = table_str.split('\n')
                        if len(lines_arr) > 2:
                            last_row = lines_arr[-2]
                            if '--' in last_row:
                                lines_arr[-2] = last_row.replace('--', f"{parts[1].strip():<2}")
                                table_str = '\n'.join(lines_arr)

            # Security Banner mapping verification logic
            if self.connected_ssid:
                if connected_is_open:
                    self.conn_status_card.configure(text=f"🚨 INSECURE WARNING: Connected to {self.connected_ssid}!", fg_color="#b71c1c", text_color="#ffffff")
                    if not self.alert_active and self.alert_triggered_for != self.connected_ssid:
                        self.alert_triggered_for = self.connected_ssid
                        self.trigger_insecure_wifi_alert(self.connected_ssid)
                else:
                    self.conn_status_card.configure(text=f"🟢 ACTIVE CONNECTION: {self.connected_ssid}", fg_color="#1b5e20", text_color="#c8e6c9")
                    self.alert_triggered_for = None
                    self.alert_active = False 
            else:
                self.conn_status_card.configure(text=f"⚪ PC NOT CONNECTED TO ANY WI-FI", fg_color="#2b313c", text_color="#a8b2c1")
                self.alert_triggered_for = None
                self.alert_active = False

            self.update_ui_textbox(table_str)
            time.sleep(1)

    def update_ui_textbox(self, compiled_data):
        self.textbox.configure(state="normal")
        self.textbox.delete("1.0", "end")
        self.textbox.insert("1.0", compiled_data)
        self.textbox.configure(state="disabled")

if __name__ == "__main__":
    app = ModernWifiAnalyzer()
    app.mainloop()
