from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timedelta
import random
import sys 
import subprocess
import os 

app = Flask(__name__)

basedir = os.path.abspath(os.path.dirname(__file__))
db_path = os.path.join(basedir, 'surveillance.db')

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + db_path


# Initialize Database & SocketIO
db = SQLAlchemy(app)


# Establish synthetic_injections table
class Synthetic_Injections(db.Model):
    __tablename__ = 'synthetic_injections'
    
    id = db.Column(db.Integer, primary_key=True)
    regime = db.Column(db.String(200)) # tells us revealed, anonymized, or tapb
    timestamp = db.Column(db.DateTime, default=datetime.now)
    status = db.Column(db.String(50), nullable=False)
    image_path = db.Column(db.String(200))
    # Tracks exactly who was seen
    person_name = db.Column(db.String(100), default="Unknown")
    duration_seconds = db.Column(db.Float, default=0.0)

    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
            'status': self.status,
            'image_path': self.image_path,
            'person_name': self.person_name,
            'duration_seconds': self.duration_seconds
        }

# Pseudonymization of events for Regime 3
identity_list = ["Person A", "Person B", "Person C"]

def establish_pseudonyms(name_list):
	mappings = {}  # establish dictionary for simple key:value pair to relate pseudoynms to personal identifiers

	# Load the TPM's HMAC key into the TPM 2.0 hardware
	load_hmac = subprocess.run(
            ["tpm2_load", "-C", "0x81010001", "-u", "TPMhmac.pub",
                "-r", "TPMhmac.priv", "-c", "TPMhmac.ctx"],
            capture_output=True, text=True
        )

	# Ensure loading has occurred without issue
	if load_hmac.returncode != 0:
            print(f"[ERROR] Failed to load TPM HMAC key: {load_hmac.stderr}")
            return None

	for name in name_list:  # Loop through all of the identifiers
	    pseudonym = subprocess.run(
            ["tpm2_hmac", "-c", "TPMhmac.ctx", "--hex"],
        # No need to echo, use input=name instead. Performs the same action as
        # echo by piping elements of names into tpm2_hmac to be pseudonymized
            input=name, capture_output=True, text=True
		)
	    if pseudonym.returncode == 0:  # Ensure pseudonyms created without issue
                pseudonym_string = pseudonym.stdout.strip()
            # Create dictionary map with person's name as key, then name's pseudonym as value
                mappings[name] = pseudonym_string

            # Add to dictionary with the clean name as a personal identifier as well
                mappings[name.replace("_", " ")] = pseudonym_string
			
	    else:
                print(f"[ERROR] Pseudonym generation failed for an authorized user: {pseudonym.stderr}")

	return mappings


# Establishing the person events (same across all 3 regimes)
def generate_injections(seed = 1):  #seed to ensure that randomness is repeatable over tests
    ranges = random.Random(seed)
    today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)

    all_dates = []
    
    for d in range(49, 0, -1): # Cycle through 49 full past days
        all_dates.append(today - timedelta(days=d))
        
    events = []

    # ---- Person A: visits twice on most days for two to four minutes ---
    a_days = sorted(ranges.sample(all_dates, 45)) # pick 45 days which is most of 49

    for day in a_days:
        for base_time in (8,17): # Morning to evening hours, runs twice since it's a tuple
            ts = day.replace(hour=base_time, minute=ranges.randint(0,59), second=ranges.randint(0,59))
            dur = round(ranges.uniform(120.0, 240.0), 2) # gives float that is rounded to 2 digits in seconds
            events.append((ts, "Person A", dur))


    # ---- Person B: visits each Monday for 45 to 60 minutes ----
    b_days = []
    for d in all_dates: 
        if d.weekday() == 0:
            b_days.append(d) # This makes sure all days in b_days are on Monday

    for day in b_days: # Give Person B a reasonable daytime visit
        ts = day.replace(hour=10, minute=ranges.randint(0,59), second=ranges.randint(0,59))
        dur = round(ranges.uniform(2700.0, 3600.0), 2)
        events.append((ts, "Person B", dur))

    # ---- Person C: visits for one to two minutes on 15 irregularly spaced dates
    c_days = sorted(ranges.sample(all_dates, 15)) # Pick 15 random dates

    for day in c_days: # Person C has a random hour of day visit
        ts = day.replace(hour=ranges.randint(0,23), minute=ranges.randint(0,59), second=ranges.randint(0,59))
        dur = round(ranges.uniform(60.0, 120.0), 2)
        events.append((ts, "Person C", dur))

    events.sort(key=lambda item: item[0]) # Sort by item (first one in each element which is the timestamp to get chronological order)
    # events is now a long list of (timestamp, person, duration) that is sorted by timestamp, ready for injection into database
    return events

def seed_to_db(events, regime="revealed", pseudonym_map=None): #Default for regime parameter
    with app.app_context():
        # Create synthetic_injections table
        db.create_all()

        # Delete all previous entries in Regime column (prevent data duplication)
        db.session.query(Synthetic_Injections).filter_by(regime=regime).delete()


        rows = []
        
        for ts, person_name, dur in events:
            # Same events, different person_name based on the regime
            if regime == "revealed": # Regime 1 
                stored_name = person_name
            elif regime == "anonymized": # Regime 2 
                stored_name = "Authorized_User"
            elif regime == "pseudonymized": # Regime 3
                # fail closed, must check that pseudonyms were properly mapped 
                if not pseudonym_map or person_name not in pseudonym_map:
                    raise RuntimeError(f"TPM pseudonym missing for {person_name}. Regime 3 is aborted")
                # .get() method to find value pair of person_name from pseudonymized_identifiers mapping dictionary
                stored_name = pseudonym_map.get(person_name)
            else: 
                raise ValueError(f"Unsupported regime type: {regime}")
            
            row = Synthetic_Injections(
                regime=regime,
                timestamp=ts, 
                status="Authorized",
                image_path=None,
                person_name=stored_name,
                duration_seconds=dur,
            ) 
            rows.append(row)

        # Stage all the rows and add them to the SQLite database
        db.session.add_all(rows)
        db.session.commit()
        print(f"[SUCCESS] Added {len(rows)} rows for regime='{regime}' into synthetic_injections table.")


if __name__ == "__main__":
    canonical_events = generate_injections(seed = 1)

    # Returns dictionary mapping of identifiers with their specific pseudonym
    pseudonymized_identifiers = establish_pseudonyms(identity_list)
    if not pseudonymized_identifiers: 
        print("[ERROR] Could not generate TPM pseudonyms for Regime 3.")
        sys.exit(1)

    seed_to_db(canonical_events, regime="revealed")
    seed_to_db(canonical_events, regime="anonymized")
    seed_to_db(canonical_events, regime="pseudonymized", pseudonym_map=pseudonymized_identifiers)

    # Quick verification
    with app.app_context():
        print("\n ---Sample rows for Regime 1 (revealed)---")
        sample_revealed = Synthetic_Injections.query.filter_by(regime="revealed").limit(5).all()
        for row in sample_revealed:
            print(row.to_dict())

        print("\n ---Sample rows for Regime 2 (anonymized)---")
        sample_anonymized = Synthetic_Injections.query.filter_by(regime="anonymized").limit(5).all()
        for row in sample_anonymized:
            print(row.to_dict())

        print("\n ---Sample rows for Regime 3 (pseudonymized)---")
        sample_pseudonymized = Synthetic_Injections.query.filter_by(regime="pseudonymized").limit(5).all()
        for row in sample_pseudonymized:
            print(row.to_dict())


