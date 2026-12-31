import face_recognition
import cv2
import numpy as np
from picamera2 import Picamera2
import time
import pickle
from gpiozero import LED
from datetime import datetime
import smtplib
from email.mime.multipart import MIMEMultipart
from cryptography.fernet import Fernet
from email.mime.text import MIMEText
from email.mime.image import MIMEImage
from dotenv import load_dotenv
import sys
import signal
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import sqlite3
import requests 
import importlib 
import urllib3
import shutil
import socketserver 
import subprocess #subprocess imported to run commands on Raspberry Pi terminal via this python file

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Load environment variable secrets 
load_dotenv("secretcredentials.env")

# import settings
import config

ALERT_COOLDOWN = 10.0
UNAUTH_THRESHOLD = 2.0 
LOG_FILE = "security_events.log"
RESET_PATIENCE = 2.0 

# Global variables for streaming
output_frame = None
lock = threading.Lock()

# Global variables for anomaly detection
baselines_data = None
current_tracking_hour = datetime.now().hour
hourly_event_count = 0
anomaly_alert_sent_this_hour = False

# Global variables for individual tracking
current_tracking_day = datetime.now().day
daily_user_counts = {}
daily_anomaly_alerts_sent = set()

# Live stopwatch tracker
active_visits = {} 
VISIT_BUFFER = 5.0 

# --TPM Functions--
def get_emailpassword():
    """Unseals the Gmail app password from the TPM2.0 hardware"""
    # Load key into volatile RAM on TPM
    loadingAppPassword = subprocess.run(
	["tpm2_load", "-C", "0x81010001", "-u", "emailpassword.pub",
	    "-r", "emailpassword.priv", "-c", "emailpassword.ctx"],
	capture_output=True, text=True  # Load email password priv/pub file into TPM
)
    # Check if the load command failed
    if loadingAppPassword.returncode != 0:
        print(f"[ERROR] Failed to load Gmail app password: {loadingAppPassword.stderr}")
        return None

    # Unseal the key
    app_password = subprocess.run(
	["tpm2_unseal", "-c", "emailpassword.ctx"],  # Unseal email app password
	capture_output=True, text=True
)
    # Verify success and extract the text
    if app_password.returncode == 0:
        # Extract the string and strip hidden whitespace
        app_password_string = app_password.stdout.strip()
        return app_password_string

    print("[WARNING] Email app password not found in vault! Emails will not be properly sent.")
    return None
	
email_password = get_emailpassword()
if not email_password:
    print("[WARNING] Email password found in vault! Alert emails will not send.")

# Configure email
SENDER_EMAIL = os.getenv("EMAIL_ADDRESS")
SENDER_PASSWORD = email_password
RECEIVER_EMAIL = os.getenv("EMAIL_ADDRESS")

def extract_identifiers(): 
    """Unseal the personal identifiers from the TPM2.0 hardware"""
    identity_list = []

    # Load identifiers into TPM
    loading_identifiers = subprocess.run(
        ["tpm2_load", "-C","0x81010001", "-u","identifiers.pub", "-r","identifiers.priv", "-c","identifiers.ctx"],
        capture_output=True, text=True
    )

    #Ensure loading has occured without issue
    if loading_identifiers.returncode != 0:
        print(f"[ERROR] Failed to load identifiers: {loading_identifiers.stderr}")
        return None

    # Unseal identifiers
    identity = subprocess.run(
        ["tpm2_unseal", "-c","identifiers.ctx"],
        capture_output=True, text=True
    )

    if identity.returncode == 0: #Ensure identifiers properly extracted
        for line in identity.stdout.split('\n'):
            cleaned_name = line.strip() 
            if cleaned_name:
                identity_list.append(cleaned_name) # Add identifiers to returned list

    return identity_list

def establish_pseudonyms(name_list): # Parameter: identity_list, list containing personal identifiers to be pseudoynmized
    mappings = {} # establish dictionary for simple key:value pair to relate pseudoynms to personal identifiers

    # Load the TPM's HMAC key into the TPM 2.0 hardware
    load_hmac = subprocess.run(
    ["tpm2_load", "-C","0x81010001", "-u","TPMhmac.pub", "-r","TPMhmac.priv", "-c","TPMhmac.ctx"],
    capture_output=True, text=True
)

    #Ensure loading has occured without issue
    if load_hmac.returncode != 0:
            print(f"[ERROR] Failed to load TPM HMAC key: {load_hmac.stderr}")
            return None

    for name in name_list: # Loop through all of the identifiers 
            pseudonym = subprocess.run(
            ["tpm2_hmac", "-c","TPMhmac.ctx", "--hex"],
            input=name, capture_output=True, text=True # No need to echo, use input=name instead. Performs the same action as echo by piping elements of names into tpm2_hmac to be pseudonymized
            )
        
            if pseudonym.returncode == 0: # Ensure pseudonyms created without issue
                        pseudonym_name  = pseudonym.stdout.strip() # Create dictionary mapping with person's name as key, then name's pseudonym as value
                        mappings[name] = pseudonym_name # Key: personal identifier, value: the generated pseudonym
                        mappings[name.replace("_", " ")] = pseudonym_name
			# Add to dictionary with clean name with the underscore removed to simplify later functions during baseline calculations
            else:
                    print(f"[ERROR] Pseudonym generation failed for an authorized user: {pseudonym.stderr}")

    return mappings

def get_fernet_encryption_key():
    """Unseals the master Fernet key from the TPM2.0 hardware"""
    #Load key into volatile RAM on TPM
    loadingFernet = subprocess.run(
	["tpm2_load", "-C","0x81010001", "-u","Fernetkey.pub", "-r","Fernetkey.priv", "-c","Fernetkey.ctx"],
	capture_output=True, text=True #Load Fernet key priv/pub file into TPM
)
    # Check if the load command failed
    if loadingFernet.returncode != 0:
        print(f"[ERROR] Failed to load Fernet key: {loadingFernet.stderr}")
        return None

    # Unseal the key
    Fernet_key = subprocess.run(
	["tpm2_unseal", "-c","Fernetkey.ctx"], #Unseal Fernet key
	capture_output=True, text=True
)
    # Verify success and extract the text
    if Fernet_key.returncode == 0:
        # Extract the string and strip hidden whitespace
        fernet_key_string = Fernet_key.stdout.strip() 
        return fernet_key_string

    print("[WARNING] BIOMETRIC_KEY not found in vault! Biometrics will not be encrypted.")
    return None

#Failsafe to ensure that the system shuts down if we don't properly unseal the Fernet key
if not get_fernet_encryption_key():  # Check to ensure Fernet key loaded properly
    print("[FATAL ERROR] TPM failed to unseal the Fernet key. Shutting down server to prevent vulnerabilities from being exploited.")
    sys.exit(1)

# Load personal identifiers from TPM (we run it here as global variable to ensure it runs only once)
Authorized_names_ram = extract_identifiers() or []

# Generate pseudonyms for personal identiifers from TPM (we run it here as global variable to ensure it runs only once)
Names_pseudonyms = establish_pseudonyms(Authorized_names_ram) or {}

# --Helper Functions--

def notify_dashboard(message, priority='INFO'): # Communicate with dashboard
    try:
        payload = {
            'timestamp': datetime.now().strftime("%H:%M:%S"),
            'message': message,
            'priority': priority
        }
        requests.post('https://localhost:5000/api/trigger_alert', json=payload, timeout=3.0, verify=False)
    except Exception as e:
        print(f"Dashboard notify failed: {e}")

# Need to fix this to ensure that we don't save any identifiers to security_events.log
def log_event(message, priority='INFO', raw_name=None): # Live event log to be displayed on dashboard
    timestamp = datetime.now().strftime("%H:%M:%S")

    # Condition for live event log where we can only save pseudonyms
    dashboard_message = message
    if raw_name:
        if is_anonymized_mode():
            clean_name = raw_name.replace('_', ' ')
            # Force pseudonymization since anonymized mode is on
            display_name = Names_pseudonyms.get(raw_name) or Names_pseudonyms.get(clean_name, "Unknown")
            # We still have our failsafe of saving "Unknown" label
            if display_name == "Unknown":
                print("[ERROR] Failure of pseudonym mapping lookup, default to Unknown label")
                log_system_event_to_db("ERROR", "Pseudonym Mapping Failure", "Defaulted identifier to generic Unknown label due to failure of pseudonymization pipeline")
        else: 
            display_name = raw_name

        dashboard_message = f"Detected: {display_name} [{message}]"

    # Condition for security_events.log where we can only save pseudonyms
    security_entry = message
    if raw_name: 
        clean_name = raw_name.replace('_', ' ')
        # Force pseudonymization for storage in the filesystem
        safe_name = Names_pseudonyms.get(raw_name) or Names_pseudonyms.get(clean_name, "Unknown")
        security_entry = f"Detected: {safe_name} [{message}]"
	
    #entry = f"[{timestamp}] {message}"
    #print(entry) 
    
    try:
        with open(LOG_FILE, "a") as f: # LOG_FILE is security_events.log which is the history of the live event log
			# It is saved to the SD card, so we have to guarantee it saves pseudonyms only
            f.write(security_entry + "\n")
    except:
        pass

    # Send to live event log to be shown on the dashboard
    dashboard_entry = f"[{timestamp}] {dashboard_message}"
    notify_dashboard(dashboard_entry, priority)

def refresh_config():
    try:
        importlib.reload(config)
    except Exception as e:
        print(f"[ERROR] Could not reload config.py: {e}")

def load_baselines(): # Extract baseline data from baselines.json
    global baselines_data
    try:
        if os.path.exists("baselines.json"):
            with open("baselines.json", "r") as f:
                baselines_data = json.load(f)
            log_event("Statistical AI Baselines successfully loaded.", priority="INFO")
        else:
            log_event("baselines.json not found. Run Flask API to generate.", priority="INFO")
    except Exception as e:
        log_event(f"Error loading baselines: {e}", priority="ALERT")

# --DB Logging Functions--
def log_event_to_db(status, image_path=None, person_name="Unknown"):
    row_id = None
    try:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        db_path = os.path.join(base_dir, "surveillance.db")
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        try:
            cursor.execute(
                "INSERT INTO detection_event (timestamp, status, image_path, person_name, duration_seconds) VALUES (?, ?, ?, ?, ?)",
                (now, status, image_path, person_name, 0.0)
            )
            row_id = cursor.lastrowid
        except sqlite3.OperationalError:
            try:
                cursor.execute(
                    "INSERT INTO detection_event (timestamp, status, image_path, person_name) VALUES (?, ?, ?, ?)",
                    (now, status, image_path, person_name)
                )
                row_id = cursor.lastrowid
            except sqlite3.OperationalError:
                cursor.execute(
                    "INSERT INTO detection_event (timestamp, status, image_path) VALUES (?, ?, ?)",
                    (now, status, image_path)
                )
                row_id = cursor.lastrowid
            
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[ERROR] Database write failed: {e}")
    
    return row_id

def update_event_duration(event_id, final_duration):
    if not event_id: return
    try:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        db_path = os.path.join(base_dir, "surveillance.db")
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        cursor.execute(
            "UPDATE detection_event SET duration_seconds = ? WHERE id = ?",
            (round(final_duration, 2), event_id)
        )
        
        conn.commit()
        conn.close()
    except Exception as e:
        pass 

def log_alert_to_db(method, recipient, event_type, status):
    try:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        db_path = os.path.join(base_dir, "surveillance.db")
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute(
            "INSERT INTO alert_log (timestamp, method, recipient, event_type, status) VALUES (?, ?, ?, ?, ?)",
            (now, method, recipient, event_type, status)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[ERROR] Database write failed (Alert Log): {e}")

def log_system_event_to_db(level, event_type, message, details=None):
    try:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        db_path = os.path.join(base_dir, "surveillance.db")
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute(
            "INSERT INTO system_log (timestamp, level, source, event_type, message, details) VALUES (?, ?, ?, ?, ?, ?)",
            (now, level, "Camera", event_type, message, details)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[ERROR] Database write failed (System Log): {e}")

def signal_handler(sig, frame):
    log_event("SYSTEM STOPPING...")
    log_system_event_to_db("INFO", "Shutdown", "Camera process stopping...")
    try:
        picam2.stop()
        output.off()
    except:
        pass
    sys.exit(0)

signal.signal(signal.SIGTERM, signal_handler)
signal.signal(signal.SIGINT, signal_handler)

def is_quiet_hours(): # Checking for quiet hour parameters
    start = config.QUIET_HOURS_START
    end = config.QUIET_HOURS_END
    try:
        if os.path.exists("settings.json"):
            with open("settings.json", "r") as f:
                settings = json.load(f)
                start = int(settings.get("quiet_start", start))
                end = int(settings.get("quiet_end", end))
    except:
        pass 

    h = datetime.now().hour
    if start > end: return h >= start or h < end
    else: return start <= h < end

def is_anonymized_mode(): # Checking for anonymzed mode status
    try:
        if os.path.exists("settings.json"):
            with open("settings.json", "r") as f:
                settings = json.load(f)
                return settings.get("anonymized_mode", False)
    except:
        pass 
    return False

# Load privacy zone settings and apply them
def get_privacy_settings():
    """Reads the privacy zone coordinates from settings.json."""
    enabled = False
    coords = (0, 0, 0, 0)
    
    try:
        if os.path.exists("settings.json"):
            with open("settings.json", "r") as f:
                settings = json.load(f)
                
            if "privacy_zone" in settings:
                pz = settings["privacy_zone"]
                enabled = pz.get("enabled", False)
                
                x1 = int(pz.get("x1", 0))
                y1 = int(pz.get("y1", 0))
                x2 = int(pz.get("x2", 0))
                y2 = int(pz.get("y2", 0))
                
                coords = (x1, y1, x2, y2)
    except Exception as e:
        pass 
        
    return enabled, coords


# This function is now OBSOLETE, replaced with the get_fernet_encryption_key() function
def get_encryption_key():
    biometric_key = os.getenv("BIOMETRIC_KEY")
    if biometric_key:
        return biometric_key.encode('utf-8') 
        
    print("[WARNING] BIOMETRIC_KEY not found! Camera cannot decrypt biometrics.")
    return None

# Streaming server class
class StreamingServer(socketserver.ThreadingMixIn, HTTPServer):
    allow_reuse_address = True
    daemon_threads = True

class MJPEGServer(BaseHTTPRequestHandler):
    def do_GET(self):
        global output_frame
        if self.path == '/stream.mjpg':
            self.send_response(200)
            self.send_header('Age', 0)
            self.send_header('Cache-Control', 'no-cache, private')
            self.send_header('Pragma', 'no-cache')
            self.send_header('Content-Type', 'multipart/x-mixed-replace; boundary=FRAME')
            self.send_header('Access-Control-Allow-Origin', '*') 
            self.end_headers()
            try:
                while True:
                    with lock:
                        if output_frame is None:
                            continue
                        (flag, encodedImage) = cv2.imencode(".jpg", output_frame)
                    
                    if not flag: continue
                    
                    self.wfile.write(b'--FRAME\r\n')
                    self.send_header('Content-Type', 'image/jpeg')
                    self.send_header('Content-Length', len(encodedImage))
                    self.end_headers()
                    self.wfile.write(encodedImage)
                    self.wfile.write(b'\r\n')
                    time.sleep(0.05) 
            except Exception as e:
                pass
        else:
            self.send_error(404)

def start_stream_server():
    try:
        server = StreamingServer(('0.0.0.0', 5001), MJPEGServer)
        
        import ssl
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile='cert.pem', keyfile='key.pem')
        server.socket = context.wrap_socket(server.socket, server_side=True)

        print("[INFO] Multi-threaded SECURE Video Stream started on port 5001")
        server.serve_forever()
    except Exception as e:
        print(f"[ERROR] Could not start stream: {e}")

# --Email Alert Functions--
last_alert_time = 0

def send_email_alert(image_frame, duration): # Unauthorized person and quiet hour breach emails
    global last_alert_time
    if (time.time() - last_alert_time) < ALERT_COOLDOWN:
        return

    log_event(f"ALERT: Sending email (Duration: {duration:.1f}s)", priority="ALERT")
    
    q_start = config.QUIET_HOURS_START
    q_end = config.QUIET_HOURS_END
    try:
        if os.path.exists("settings.json"):
            with open("settings.json", "r") as f:
                s = json.load(f)
                q_start = s.get("quiet_start", q_start)
                q_end = s.get("quiet_end", q_end)
    except: pass

    event_type_log = "Unauthorized Person"
    if is_quiet_hours():
        event_type_log = "Quiet Hours Breach"

    try:
        _, encoded = cv2.imencode(".jpg", image_frame)
        msg = MIMEMultipart()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        if is_quiet_hours() and is_anonymized_mode():
            subj = f"URGENT: QUIET HOURS BREACH - {now_str}"
            body = (
                f"SECURITY WARNING: QUIET HOURS VIOLATION\n"
                f"=======================================\n"
                f"Time of Incident: {now_str}\n"
                f"Duration in View: {duration:.1f} seconds\n"
                f"Quiet Hours Schedule: {q_start}:00 - {q_end}:00\n"
                f"\n--- System Settings ---\n"
                f"Trigger Threshold: {UNAUTH_THRESHOLD} seconds\n"
                f"Alert Cooldown: {ALERT_COOLDOWN} seconds\n"
                f"=======================================\n\n"
                f"An unauthorized person was detected during restricted hours.\n"
                f"Anonymized mode is ON; thus, the latest capture is not attached for review to respect personal privacy."
            )
        elif is_quiet_hours() and not is_anonymized_mode():
            subj = f"URGENT: QUIET HOURS BREACH - {now_str}"
            body = (
                f"SECURITY WARNING: QUIET HOURS VIOLATION\n"
                f"=======================================\n"
                f"Time of Incident: {now_str}\n"
                f"Duration in View: {duration:.1f} seconds\n"
                f"Quiet Hours Schedule: {q_start}:00 - {q_end}:00\n"
                f"\n--- System Settings ---\n"
                f"Trigger Threshold: {UNAUTH_THRESHOLD} seconds\n"
                f"Alert Cooldown: {ALERT_COOLDOWN} seconds\n"
                f"=======================================\n\n"
                f"An unauthorized person was detected during restricted hours.\n"
                f"Please review the attached image immediately"
            )
        elif not is_quiet_hours() and not is_anonymized_mode():
            subj = f"Security Alert: Unauthorized Person - {now_str}"
            body = (
                f"SECURITY ALERT: UNAUTHORIZED ACTIVITY\n"
                f"---------------------------------------\n"
                f"Time: {now_str}\n"
                f"Duration in View: {duration:.1f} seconds\n"
                f"\n--- System Settings ---\n"
                f"Trigger Threshold: {UNAUTH_THRESHOLD} seconds\n"
                f"Alert Cooldown: {ALERT_COOLDOWN} seconds\n"
                f"---------------------------------------\n\n"
                f"An unknown individual has been detected by the security system.\n"
                f"See the attached capture for details."
            )
        else:
            subj = f"Security Alert: Unauthorized Person - {now_str}"
            body = (
                f"SECURITY ALERT: UNAUTHORIZED ACTIVITY\n"
                f"---------------------------------------\n"
                f"Time: {now_str}\n"
                f"Duration in View: {duration:.1f} seconds\n"
                f"\n--- System Settings ---\n"
                f"Trigger Threshold: {UNAUTH_THRESHOLD} seconds\n"
                f"Alert Cooldown: {ALERT_COOLDOWN} seconds\n"
                f"---------------------------------------\n\n"
                f"An unknown individual has been detected by the security system.\n"
                f"Anonymized mode is ON; thus, the latest capture is not attached for review to respect personal privacy."
            )

        msg['Subject'] = subj
        msg['From'] = SENDER_EMAIL
        msg['To'] = RECEIVER_EMAIL
        msg.attach(MIMEText(body))
        if not is_anonymized_mode(): # During anonymized mode ON, we DO NOT send an image of the current state to protect personal identity
            msg.attach(MIMEImage(encoded.tobytes(), name="security_capture.jpg")) # Send jpg image of instance in the email

        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as s:
            s.login(SENDER_EMAIL, SENDER_PASSWORD)
            s.sendmail(SENDER_EMAIL, RECEIVER_EMAIL, msg.as_string())
        
        log_event("EMAIL SENT SUCCESSFULLY", priority="INFO")
        log_alert_to_db("Email", RECEIVER_EMAIL, event_type_log, "Success")
        last_alert_time = time.time()
    except Exception as e:
        log_event(f"EMAIL FAILED: {e}", priority="ALERT")
        log_alert_to_db("Email", RECEIVER_EMAIL, event_type_log, "Failed")

def send_anomaly_alert(image_frame, current_count, threshold, hour_label): # Number of events detected exceeding typical threshold email 
	
    log_event(f"STATISTICAL ANOMALY: {current_count} events exceeds normal threshold of {threshold}", priority="ALERT")
    
    try:
        _, encoded = cv2.imencode(".jpg", image_frame)
        msg = MIMEMultipart()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        msg['Subject'] = f"AI Anomaly Detected: Unusual Traffic Spike ({hour_label})"
        msg['From'] = SENDER_EMAIL
        msg['To'] = RECEIVER_EMAIL

        if not is_anonymized_mode():
            body = (
                f"STATISTICAL ANOMALY ALERT: UNUSUAL TRAFFIC SPIKE\n"
                f"=============================================\n"
                f"Time of Detection: {now_str}\n"
                f"Current Hour: {hour_label}\n"
                f"\n--- Statistical Baseline Data ---\n"
                f"Events Detected This Hour: {current_count}\n"
                f"Anomaly Threshold (Mean + 2 StdDev): {threshold}\n"
                f"=============================================\n\n"
                f"The baseline engine has flagged the current traffic volume as a statistical anomaly "
                f"based on your historical household patterns. This indicates unusually high activity.\n\n"
                f"Latest capture attached for review."
            )
        else: 
            body = (
                f"STATISTICAL ANOMALY ALERT: UNUSUAL TRAFFIC SPIKE\n"
                f"=============================================\n"
                f"Time of Detection: {now_str}\n"
                f"Current Hour: {hour_label}\n"
                f"\n--- Statistical Baseline Data ---\n"
                f"Events Detected This Hour: {current_count}\n"
                f"Anomaly Threshold (Mean + 2 StdDev): {threshold}\n"
                f"=============================================\n\n"
                f"The baseline engine has flagged the current traffic volume as a statistical anomaly "
                f"based on your historical household patterns. This indicates unusually high activity.\n\n"
                f"Anonymized mode is ON; thus, the latest capture is not attached for review to respect personal privacy."
            )

        msg.attach(MIMEText(body))
        if not is_anonymized_mode(): # During anonymized mode ON, we DO NOT send an image of the current state to protect personal identity
            msg.attach(MIMEImage(encoded.tobytes(), name="anomaly_capture.jpg"))

        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as s:
            s.login(SENDER_EMAIL, SENDER_PASSWORD)
            s.sendmail(SENDER_EMAIL, RECEIVER_EMAIL, msg.as_string())
        
        log_event("ANOMALY EMAIL SENT SUCCESSFULLY", priority="INFO")
        log_alert_to_db("Email", RECEIVER_EMAIL, "Statistical Anomaly", "Success")
    except Exception as e:
        log_event(f"ANOMALY EMAIL FAILED: {e}", priority="ALERT")
        log_alert_to_db("Email", RECEIVER_EMAIL, "Statistical Anomaly", "Failed")


def send_individual_anomaly_alert(image_frame, person_name, current_count, threshold): # Individualized anomaly email
	# Add pseudonym pipeline to send pseudonyms during anonymized mode
    if is_anonymized_mode():
        clean_name = person_name.replace('_', ' ')
        person_name = Names_pseudonyms.get(person_name) or Names_pseudonyms.get(clean_name, "Unknown") #Default to "Unknown" value to preserve system security and print console error to prevent silent continue
		# Cannot default to person_name if mapping fails since this results in a personal identifier being leaked

    if person_name == "Unknown": # Console error to notify administrator
        print("[ERROR] Failure of pseudonym mapping lookup, default to Unknown label")
        log_system_event_to_db("ERROR", "Pseudonym Mapping Failure", "Defaulted identifier to generic Unknown label due to failure of pseudonymization pipeline") # Log this error to system report table on SQLite database
	
    log_event(f"BEHAVIORAL ANOMALY: ({current_count} visits) exceeds daily limit of {threshold}", priority="ALERT", raw_name = person_name)
    
    try:
        _, encoded = cv2.imencode(".jpg", image_frame)
        msg = MIMEMultipart()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        msg['Subject'] = f"Detection Frequency Alert: Unusual Activity for {person_name}"
        msg['From'] = SENDER_EMAIL
        msg['To'] = RECEIVER_EMAIL

        if not is_anonymized_mode():
            body = (
                f"INDIVIDUAL FREQUENCY ALERT: BEHAVIORAL ANOMALY\n"
                f"=============================================\n"
                f"Time of Detection: {now_str}\n"
                f"Individual Flagged: {person_name}\n"
                f"\n--- Statistical Baseline Data ---\n"
                f"Total Detections Today: {current_count}\n"
                f"Daily Threshold (Mean + 2 StdDev): {threshold}\n"
                f"=============================================\n\n"
                f"{person_name} has been flagged for unusually high frequency today based on "
                f"their historical baseline.\n\n"
                f"Latest capture attached for review."
            )
        else: 
            body = (
                f"INDIVIDUAL FREQUENCY ALERT: BEHAVIORAL ANOMALY\n"
                f"=============================================\n"
                f"Time of Detection: {now_str}\n"
                f"Individual Flagged: {person_name}\n"
                f"\n--- Statistical Baseline Data ---\n"
                f"Total Detections Today: {current_count}\n"
                f"Daily Threshold (Mean + 2 StdDev): {threshold}\n"
                f"=============================================\n\n"
                f"{person_name} has been flagged for unusually high frequency today based on "
                f"their historical baseline.\n\n"
                f"Anonymized mode is ON; thus, the latest capture is not attached for review to respect personal privacy."
            )
        
        msg.attach(MIMEText(body))
        if not is_anonymized_mode(): # During anonymized mode ON, we DO NOT send an image of the current state to protect personal identity
            msg.attach(MIMEImage(encoded.tobytes(), name="anomaly_capture.jpg"))

        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as s:
            s.login(SENDER_EMAIL, SENDER_PASSWORD)
            s.sendmail(SENDER_EMAIL, RECEIVER_EMAIL, msg.as_string())
        
        log_event("INDIVIDUAL ANOMALY EMAIL SENT", priority="INFO")
        log_alert_to_db("Email", RECEIVER_EMAIL, "Behavioral Anomaly", "Success")
    except Exception as e:
        log_event(f"INDIVIDUAL ANOMALY EMAIL FAILED: {e}", priority="ALERT")
        log_alert_to_db("Email", RECEIVER_EMAIL, "Behavioral Anomaly", "Failed")


def send_duration_anomaly_alert(image_frame, person_name, duration, threshold): # Individualized duration exceeds normal threshold
    # anonymized mode has us send emails in pseudonyms
    if is_anonymized_mode():
        clean_name = person_name.replace('_', ' ')
        person_name = Names_pseudonyms.get(person_name) or Names_pseudonyms.get(clean_name, "Unknown")
    
    if person_name == "Unknown": # Console error to notify administrator
        print("[ERROR] Failure of pseudonym mapping lookup, default to Unknown label")
        log_system_event_to_db("ERROR", "Pseudonym Mapping Failure", "Defaulted identifier to generic Unknown label due to failure of pseudonymization pipeline")
	
    log_event(f"DURATION ANOMALY: ({duration:.1f}s) exceeded limit of {threshold}s", priority="ALERT", raw_name = person_name)
    
    try:
        _, encoded = cv2.imencode(".jpg", image_frame)
        msg = MIMEMultipart()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        msg['Subject'] = f"Visit Duration Anomaly: Unusual Loitering by {person_name}"
        msg['From'] = SENDER_EMAIL
        msg['To'] = RECEIVER_EMAIL
        
        if not is_anonymized_mode():
            body = (
                f"VISIT DURATION ALERT: BEHAVIORAL ANOMALY\n"
                f"=============================================\n"
                f"Time of Detection: {now_str}\n"
                f"Individual Flagged: {person_name}\n"
                f"\n--- Statistical Baseline Data ---\n"
                f"Current Visit Duration: {duration:.1f} seconds\n"
                f"Maximum Normal Threshold: {threshold:.1f} seconds\n"
                f"=============================================\n\n"
                f"{person_name} has been present in front of the camera for an unusually long period "
                f"compared to their historical visits. Recommended to look into {person_name}'s activity.\n\n"
                f"Latest capture attached for review."
            )
        else: 
            body = (
                f"VISIT DURATION ALERT: BEHAVIORAL ANOMALY\n"
                f"=============================================\n"
                f"Time of Detection: {now_str}\n"
                f"Individual Flagged: {person_name}\n"
                f"\n--- Statistical Baseline Data ---\n"
                f"Current Visit Duration: {duration:.1f} seconds\n"
                f"Maximum Normal Threshold: {threshold:.1f} seconds\n"
                f"=============================================\n\n"
                f"{person_name} has been present in front of the camera for an unusually long period "
                f"compared to their historical visits. Recommended to look into {person_name}'s activity.\n\n"
                f"Anonymized mode is ON; thus, the latest capture is not attached for review to respect personal privacy."
            )

        msg.attach(MIMEText(body))
        if not is_anonymized_mode(): # During anonymized mode ON, we DO NOT send an image of the current state to protect personal identity
            msg.attach(MIMEImage(encoded.tobytes(), name="anomaly_capture.jpg"))

        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as s:
            s.login(SENDER_EMAIL, SENDER_PASSWORD)
            s.sendmail(SENDER_EMAIL, RECEIVER_EMAIL, msg.as_string())
        
        log_event("DURATION ANOMALY EMAIL SENT", priority="INFO")
        log_alert_to_db("Email", RECEIVER_EMAIL, "Duration Anomaly", "Success")
    except Exception as e:
        log_event(f"DURATION ANOMALY EMAIL FAILED: {e}", priority="ALERT")
        log_alert_to_db("Email", RECEIVER_EMAIL, "Duration Anomaly", "Failed")


# Bounding box drawing function
def draw_results(frame, locations, names):
    for (top, right, bottom, left), name in zip(locations, names):
        top *= scaler
        right *= scaler
        bottom *= scaler
        left *= scaler
        
        is_authorized = False
        if name in Authorized_names_ram: #Authorized_names_ram is the list of personal identifiers we have extracted from the TPM, replaces extraction from config.py
            is_authorized = True
        elif name.replace('_', ' ') in Authorized_names_ram:
            is_authorized = True
            name = name.replace('_', ' ') 

        if is_anonymized_mode(): 
            cleaned_name = name.replace('_', ' ')
            pseudonym = Names_pseudonyms.get(name) or Names_pseudonyms.get(cleaned_name, "Unknown")

	    # Cut the pseudonym string down to the first 8 characters to prevent 64 characters from run off 
            if pseudonym != "Unknown":
                name = pseudonym[:8]
            else:
                name = "Unknown"


        if is_authorized:
            color = (0, 255, 0) # Green
        else:
            color = (0, 0, 255) # Red

        cv2.rectangle(frame, (left, top), (right, bottom), color, 3)
        cv2.rectangle(frame, (left -3, top - 35), (right+3, top), color, cv2.FILLED)
        font = cv2.FONT_HERSHEY_DUPLEX
        cv2.putText(frame, name, (left + 6, top - 6), font, 1.0, (255, 255, 255), 1)
        
        if is_authorized:
             cv2.putText(frame, "Authorized", (left + 6, bottom + 23), font, 0.6, color, 1)
        else:
             cv2.putText(frame, "Unauthorized", (left + 6, bottom + 23), font, 0.6, color, 1)

    if is_quiet_hours():
        cv2.putText(frame, "QUIET HOURS ACTIVE", (20, 60), cv2.FONT_HERSHEY_SIMPLEX, 1, (0, 0, 255), 2)
    
    return frame

# Main Setup 
log_event("SYSTEM STARTING UP...")
log_system_event_to_db("INFO", "Startup", "Camera script initializing...")

# Load facial encodings
try:
    with open("encodings.pickle", "rb") as f:
        raw_file_data = f.read()
            
    key = get_fernet_encryption_key()
    
    if key: # Decrypting the encrypted encodings.pickle file
        try:
            fernet_padlock = Fernet(key)
            decrypted_bytes = fernet_padlock.decrypt(raw_file_data)
            data = pickle.loads(decrypted_bytes)
            log_event("Biometric data securely decrypted in RAM.", priority="INFO")
            
        except Exception as decrypt_error:
            print(f"[WARNING] Decryption failed (maybe it's an old unencrypted file?): {decrypt_error}")
            data = pickle.loads(raw_file_data)
    else:
        data = pickle.loads(raw_file_data)
        
    known_encodings = data["encodings"]
    known_names = data["names"]
    log_event(f"Loaded {len(known_names)} face encodings.")

    # shutil.rmtree(dataset) # Delete dataset folder since it contains identifying information after encodings.pickle is created since that is all we need

except Exception as e:
    msg = f"CRITICAL ERROR: Could not load encodings: {e}"
    log_event(msg, priority="ALERT")
    log_system_event_to_db("ERROR", "Startup Failed", msg)
    sys.exit(1)

# Load statistical baselines
load_baselines()

picam2 = Picamera2()
config_cam = picam2.create_preview_configuration(main={"format": 'XRGB8888', "size": (1920, 1080)})
picam2.configure(config_cam)
picam2.start()

output = LED(17)
scaler = 4

# Timing variables
unauth_start = None
last_unauth_seen_time = 0 

# Performance tracking
perf_frame_count = 0
perf_start_time = time.time()
perf_last_log_time = time.time()
LOG_INTERVAL = 60 

# Config reload
last_config_check_time = 0
CONFIG_CHECK_INTERVAL = 5.0 

t = threading.Thread(target=start_stream_server, daemon=True)
t.start()

refresh_config()

log_event("CAMERA ACTIVE. MONITORING...")
log_system_event_to_db("INFO", "Running", "Camera loop started")

# Main camera inference loop
while True:
    try:
        loop_start = time.time() 
        now_time = time.time()

        if time.time() - last_config_check_time > CONFIG_CHECK_INTERVAL:
            refresh_config()
            last_config_check_time = time.time()

        now_hour = datetime.now().hour
        if now_hour != current_tracking_hour:
            current_tracking_hour = now_hour
            hourly_event_count = 0
            anomaly_alert_sent_this_hour = False
            load_baselines()

        now_day = datetime.now().day
        if now_day != current_tracking_day:
            current_tracking_day = now_day
            daily_user_counts = {}
            daily_anomaly_alerts_sent = set()

        frame = picam2.capture_array()
        frame = cv2.flip(frame, 0)
        
        # --Privacy zone mask--
        privacy_zone_enabled, privacy_zone_coords = get_privacy_settings()

        if privacy_zone_enabled:
            x1, y1, x2, y2 = privacy_zone_coords
            
            if x2 > x1 and y2 > y1: # Ensure valid user entered dimensions before masking 
                try:
                    rectangle = frame[y1:y2, x1:x2]
                    # Apply Gaussian blur to the selected region
                    blurred_rectangle = cv2.GaussianBlur(rectangle, (99, 99), 30)
                    # Stitch the blurred piece back into the main frame
                    frame[y1:y2, x1:x2] = blurred_rectangle
                except Exception as e:
                    print(f"Privacy Blur Error (check coordinates): {e}")
        
        
        small = cv2.resize(frame, (0, 0), fx=1/scaler, fy=1/scaler)
        rgb = cv2.cvtColor(small, cv2.COLOR_BGR2RGB)
        
        locs = face_recognition.face_locations(rgb)
        encs = face_recognition.face_encodings(rgb, locs)
        
        auth_found = False
        unauth_found = False
        names_found = []

        for enc in encs: # Facial recognition comparison to encodings, tolerance set to 45%
            matches = face_recognition.compare_faces(known_encodings, enc, tolerance=0.45)
            name = "Unknown"
            dists = face_recognition.face_distance(known_encodings, enc)
            
            if len(dists) > 0:
                best = np.argmin(dists)
                if matches[best]:
                    name = known_names[best]
            
            names_found.append(name)
            
            is_auth = False
            if name in Authorized_names_ram or name.replace('_', ' ') in Authorized_names_ram:
                is_auth = True

            if is_auth:
                auth_found = True
            else:
                unauth_found = True

        for name in names_found: # Checking for user authorization
            clean_name = name.replace('_', ' ') 
            is_auth = (name in Authorized_names_ram or clean_name in Authorized_names_ram)
            if not is_auth:
                clean_name = "Unknown"
                
            if clean_name not in active_visits:
                status = "Authorized" if is_auth else "Unauthorized"


				# IMPORTANT NOTE: clean_name still is and will always remain as the holder for the personal identifier
                db_name = clean_name # Log the cleaner version of a name without space when Anonymized mode is off

                # if is_auth and is_anonymized_mode():
                # We ONLY store pseudonyms in the SQLite database now
                db_name = Names_pseudonyms.get(name) or Names_pseudonyms.get(clean_name, "Unknown") 
                    # Use get method for dictionary instead of Names_pseudonyms[name] to ensure no KeyError is every returned, thus crashing program
                
                db_id = log_event_to_db(status, person_name=db_name) # Logging to database in now pseudonyms
                
                active_visits[clean_name] = { 
                    'start': now_time,
                    'last_seen': now_time,
                    'db_id': db_id,
                    'alert_sent': False,
                    'raw_name': name
                }

                if is_anonymized_mode():
                    anonymous_name = db_name #pseudonymized for the live event log
                else: 
                    anonymous_name = clean_name # normal personal identifier for the live event log
                    
                # Note that status is just AUTHORIZED or UNAUTHORIZED which is fed as the argument into the log_event function, later add more information when logging messages
                log_event(status.upper(), raw_name = clean_name) # Switch to clean_name to be logged since db_name is always pseudonyms, anonymized mode is a display setting
                hourly_event_count += 1 
                
                if baselines_data and not anomaly_alert_sent_this_hour: # Anomaly checks
                    dt = datetime.now()
                    bucket = "Weekend" if dt.weekday() >= 5 else "Weekday"
                    am_pm = "AM" if dt.hour < 12 else "PM"
                    display_h = dt.hour if dt.hour <= 12 else dt.hour - 12
                    if display_h == 0: display_h = 12
                    hour_label = f"{display_h}:00 {am_pm}"
                    
                    hour_stats = baselines_data.get("statistical_baselines", {}).get(bucket, {}).get(hour_label)
                    if hour_stats:
                        threshold = hour_stats.get("anomaly_threshold_2SD", 9999)
                        if hourly_event_count > threshold: #send anomaly email if there is more total events than normal
                            send_anomaly_alert(frame, hourly_event_count, threshold, hour_label)
                            anomaly_alert_sent_this_hour = True
                
                daily_user_counts[clean_name] = daily_user_counts.get(clean_name, 0) + 1
                if baselines_data and clean_name not in daily_anomaly_alerts_sent:
                    indiv_stats = baselines_data.get("individual_daily_frequency", {}) # Extract typical frequency for individuals from baselines.json

                    pseudonym_name = Names_pseudonyms.get(name) or Names_pseudonyms.get(clean_name, clean_name)
                    
                    if pseudonym_name in indiv_stats: # Check for pseudonyms since that is the label on our baseline calculations now
                        threshold = indiv_stats[pseudonym_name].get("anomaly_threshold_2SD", 9999)
                    elif name in indiv_stats:
                        threshold = indiv_stats[name].get("anomaly_threshold_2SD", 9999)
                    elif clean_name in indiv_stats:
                        threshold = indiv_stats[clean_name].get("anomaly_threshold_2SD", 9999)
                    elif clean_name == "Unknown":
                        threshold = 0
                    else:
                        threshold = getattr(config, 'NEW_USER_GRACE_THRESHOLD', 5)
                        
                    if daily_user_counts[clean_name] > threshold: #if user counts exceed their stdev threshold, then we send a personalized anomaly alert
                        send_individual_anomaly_alert(frame, clean_name, daily_user_counts[clean_name], threshold) # Clean name, which is still a personal identifier, is what is sent in the emails
                        daily_anomaly_alerts_sent.add(clean_name)
            else:
                active_visits[clean_name]['last_seen'] = now_time

            current_duration = now_time - active_visits[clean_name]['start']
            
            if baselines_data and not active_visits[clean_name]['alert_sent']:
                dur_stats = baselines_data.get("typical_visit_durations", {}) # Extract the baselines for typical durations
                raw_name = active_visits[clean_name]['raw_name']

                pseudonym_name = Names_pseudonyms.get(name) or Names_pseudonyms.get(clean_name, clean_name)
                
                if pseudonym_name in dur_stats: #Baselines are in pseudonyms now so we must check it first
                    threshold = dur_stats[pseudonym_name].get("anomaly_max_duration", 9999)
                elif raw_name in dur_stats:
                    threshold = dur_stats[raw_name].get("anomaly_max_duration", 9999)
                elif clean_name in dur_stats:
                    threshold = dur_stats[clean_name].get("anomaly_max_duration", 9999)
                else:
                    threshold = getattr(config, 'DEFAULT_MAX_DURATION', 300) # If problem extracting from config, default to 300 seconds
                    
                if current_duration > threshold:
                    send_duration_anomaly_alert(frame, clean_name, current_duration, threshold)
                    active_visits[clean_name]['alert_sent'] = True 

        expired_visits = []
        for v_name, v_data in active_visits.items():
            if now_time - v_data['last_seen'] > VISIT_BUFFER:
                final_duration = v_data['last_seen'] - v_data['start']
                update_event_duration(v_data['db_id'], final_duration)
                expired_visits.append(v_name)
                
        for v_name in expired_visits:
            del active_visits[v_name]


        if unauth_found and not auth_found:
            output.on()
            last_unauth_seen_time = time.time() 
            
            if unauth_start is None: # Timing unauthorized detections
                unauth_start = time.time()
                log_event("Timer Started: Unauthorized detection...")
            
            elapsed = time.time() - unauth_start
            if elapsed >= UNAUTH_THRESHOLD:
                send_email_alert(frame, elapsed)
                unauth_start = None 
                
        else:
            output.off()
            if unauth_start is not None:
                time_since_last_seen = time.time() - last_unauth_seen_time
                if time_since_last_seen > RESET_PATIENCE:
                    unauth_start = None

        display_frame = draw_results(frame.copy(), locs, names_found)
        with lock:
            output_frame = display_frame
        
        loop_end = time.time()
        loop_duration = loop_end - loop_start
        perf_frame_count += 1
        
        if (loop_end - perf_last_log_time) > LOG_INTERVAL: # Logging performance metrics to SQLite database system_log table
            elapsed_time = loop_end - perf_last_log_time
            fps = perf_frame_count / elapsed_time
            avg_latency = loop_duration * 1000 
            
            log_system_event_to_db(
                "INFO", 
                "Performance", 
                "Routine metrics logged", 
                f"FPS: {fps:.2f}, Latency: {avg_latency:.1f}ms"
            )
            
            perf_frame_count = 0
            perf_last_log_time = loop_end

        time.sleep(0.01)

    except Exception as e:
        log_event(f"LOOP ERROR: {e}", priority="ALERT")
        log_system_event_to_db("ERROR", "Runtime Error", str(e))
        break

picam2.stop()
output.off()
