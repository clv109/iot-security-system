from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timedelta
import random
import sys 
import json
import math 
import statistics 
from collections import defaultdict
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


def calculate_synthetic_baselines(regime, output_file):
    """Calculates Mean and Standard Deviation and saves it to a JSON file for each regime of the synthetic injections"""
	# Overall the same structure as the backend is used since synthetic_injections table is modeled after detetection_events
    with app.app_context():
        try:
            print("[REPORT ENGINE] Recalculating statistical traffic baselines...")
			# Use defaultdict to effectively make nested dictionaries

            cutoff_date = datetime.now() - timedelta(days=50)

			# Establish the events list for the synthetic injections
            events = Synthetic_Injections.query.filter(Synthetic_Injections.regime == regime, 
		Synthetic_Injections.timestamp >= cutoff_date).all()
			
            if not events:
                return {"status": "error", "message": "Not enough data."}
				
			# 1. Overall hourly traffic baselines (general events) 
            traffic_data = {
                "Weekday": defaultdict(lambda: defaultdict(int)),
                "Weekend": defaultdict(lambda: defaultdict(int))
				# Set up the nested dictionary: defaultdict with lambda as the hour, int
				# as the date
            }
            unique_days = {"Weekday": set(), "Weekend": set()}
			# Use set() to ensure we don't have duplicate dates added

            for e in events:
                dt = e.timestamp
                date_key = dt.date()
                hour = dt.hour

                bucket = "Weekend" if dt.weekday() >= 5 else "Weekday"
                # Checks back to the nested dictionary (and adds the hour/date
                # if not there), adding 1 for one event at a certain timestamp
                traffic_data[bucket][hour][date_key] += 1
                # Add dates to unique_days dictionary so we can count up the
                # total # of weekdays/weekends we have data for
                unique_days[bucket].add(date_key)

            num_weekdays = len(unique_days["Weekday"])
            num_weekends = len(unique_days["Weekend"])

            baselines = {"Weekday": {}, "Weekend": {}}

            for bucket in ["Weekday", "Weekend"]:  # Two iterations: first calculataes for weekdays, then weekends
                # Total of number of days for weekday (first iteration) or
                # weekend (second iteration)
                num_days = len(unique_days[bucket])
                if num_days == 0: continue

                for hour in range(24):  # Loop through every single hour of the day
                    counts = []  # Contains the total events for a specific hour of day and continues iterating for every hour
                    # Looks through all unique dates for a specific hour in
                    # that bucket and adds their # of events to count
                    for d in unique_days[bucket]:
                        # Custom fallback value to keep the calculations moving if a time doesn't exist
                        counts.append(traffic_data[bucket][hour].get(d, 0))

                    mean = sum(counts) / num_days
                    variance = sum((x - mean) ** 2 for x in counts) / num_days
                    std_dev = math.sqrt(variance)
					# Performing calculations for mean, variance, and standard deviation

                    am_pm = "AM" if hour < 12 else "PM"
                    display_h = hour if hour <= 12 else hour - 12
                    if display_h == 0: display_h = 12
                    hour_label = f"{display_h}:00 {am_pm}"

                    baselines[bucket][hour_label] = {  # This is where we save the calculated data for the weekday/weekend and a specific hour
                        "mean_traffic": round(mean, 2),
                        "standard_deviation": round(std_dev, 2),
                        "anomaly_threshold_2SD": round(mean + (2 * std_dev), 2)
                    }

        # --2. Daily frequency for individual baselines and anomalies --
	    # Daily frequency for individuals is based on the person label within the regime
            person_daily_counts = defaultdict(lambda: defaultdict(int))  # person -> date -> count
            for e in events:
                # Pulls from timestamp column and only takes date (not time)
                date_str = e.timestamp.strftime("%Y-%m-%d")
                # Uses get_attr method to extract the person's name from the person_name column
                personal_name = getattr(e, 'person_name', 'Unknown') or 'Unknown'
		# Once a person's name is extracted from the SQLite database, we must map
		# it to its pseudonym to be stored

                if personal_name != "Unknown":
                    # clean_name = personal_name.replace("_", " ")
				# If it's a plaintext name, this grabs the pseudonym string
				# If the name is already a pseudonym (i.e. anonymized mode was on) then.get() fails and it defaults to the personal_name that was already the pseudonym; this is the condition that always occurs now since the SQLite database only contains pseudonyms
                    # pseudonymized_name = Names_pseudonyms.get(personal_name) or Names_pseudonyms.get(clean_name, personal_name)
                    pseudonymized_name = personal_name # database already contains all pseudonyms so no need for this lookup anymore
                else:
                    pseudonymized_name = "Unknown"

		# We now save the pseudonym as a key to the dictionary instead of the
		# personal identifier
                # For each event, add to dictionary (if their
                # pseudonym/timestamp doesn't already exist) one detection
                person_daily_counts[pseudonymized_name][date_str] += 1

            individual_stats = {}
            total_days_in_window = 50

            for name, date_counts in person_daily_counts.items():  # Iterates for however many people are in person_daily_counts
                # Counts how many total dates of detection there are inside the
                # inner date_counts dictionary for a specific person
                days_seen = len(date_counts)
                days_unseen = total_days_in_window - days_seen

                # Extracts all the values of the dates which is the inner dictionary (so the number of detections) then adds to a list
                counts_list = list(date_counts.values()) + [0] * days_unseen
				# Need to add the number of unseen days as blank zeroes into the list to
				# ensure we can use statistics library to effectively calculate mean and
				# stdev of numerical values in a list

                # Set grace period for newly registered users (3 days of data)
                if days_seen < 3 and name != "Unknown":
                     continue

                # Statistics library to calculate mean, stdev of number of
                # detections across 50 days
                mean_val = statistics.mean(counts_list)
                sd_val = statistics.pstdev(counts_list)

                individual_stats[name] = {  # Add to dictionary based on the name of each user
                    "mean_daily_appearances": round(mean_val, 2),
                    "std_dev": round(sd_val, 2),
                    "anomaly_threshold_2SD": math.ceil(mean_val + (2 * sd_val))
                }

            # -- 3. Typical visit durations baselines/anomalies --
	    # Typical visit durations for individuals are associated with the personal label based on the regime
            person_durations = defaultdict(list)
            for e in events:
                personal_name = getattr(e, 'person_name', 'Unknown') or 'Unknown'
                dur = getattr(e, 'duration_seconds', 0.0)
				# Once we extract a personal identifier and then their duration, we
				# translate the name to a pseudonym to be stored
                if dur > 0:  # Ignore rows with 0.0
                    if personal_name != "Unknown":
                        # clean_name = personal_name.replace("_", " ")
			# Similar pipeline to the daily frequency, we use .get() method to check
			# personal_name and clean_name for its matching pseudonym
                        # pseudonymized_name = Names_pseudonyms.get(personal_name) or Names_pseudonyms.get(clean_name, personal_name)
                        pseudonymized_name = personal_name
                    else:
                        pseudonymized_name = "Unknown"

                    person_durations[pseudonymized_name].append(dur)

            duration_stats = {}
            for name, d_list in person_durations.items():
                # Once again grace period with 3 recorded visits
                if len(d_list) < 3 and name != "Unknown":
                    continue

                mean_dur = statistics.mean(d_list)
                sd_dur = statistics.pstdev(d_list) if len(d_list) > 1 else 0.0

                duration_stats[name] = {
                    "mean_duration_seconds": round(mean_dur, 2),
                    "std_dev": round(sd_dur, 2),
                    "anomaly_max_duration": round(mean_dur + (2 * sd_dur), 2)
                }

            final_data = {
                "dataset_size": {
                    "total_weekdays_analyzed": num_weekdays,
                    "total_weekends_analyzed": num_weekends
                },
                "statistical_baselines": baselines,
                "individual_daily_frequency": individual_stats,
                "typical_visit_durations": duration_stats
            }

            # Save calculations to a file in baselines.json
            with open(output_file, "w") as f:
                json.dump(final_data, f, indent=4)

            print(
                f"[REPORT ENGINE] Baselines successfully updated for '{regime}' and saved to {output_file}.")

            return final_data

        except Exception as e:
            print(f"[ERROR] Failed to calculate baselines: {e}")
            return {"status": "error"}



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

	# Create the JSON files with all of the baselines/anomalies for each regime 
    results = {}
    for regime in ("revealed", "anonymized", "pseudonymized"):
        out_path = f"baselines_{regime}.json"
		# results dictionary that is indexed by regime 
        results[regime] = calculate_synthetic_baselines(regime, out_path)

	# Separate dictionaries for each regime
    rev = results["revealed"]
    anon = results["anonymized"]
    tapb = results["pseudonymized"]
		

    # Quick verification of properly logged regimes onto the SQLite database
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

	# Ideally, regimes 1 and 3 should have matching statistics 
    assert rev["statistical_baselines"] == tapb["statistical_baselines"], "Hourly mismatch between regimes 1 and 3"
    for raw_name in identity_list: # note that identity_list contains Person A, Person B, Person C
        pseudo = pseudonymized_identifiers[raw_name] # pseudonym mapping to match raw name with its correct pseudonym
        assert rev["individual_daily_frequency"][raw_name] == tapb["individual_daily_frequency"][pseudo], f"Frequency mismatch for {raw_name}"
        assert rev["typical_visit_durations"][raw_name] == tapb["typical_visit_durations"][pseudo], f"User visit duration mismatch for {raw_name}"

    print("\n [VERIFIED] Regime 1 (revealed) and Regime 3 (pseudonymized) baselines match identically.")
    print("Regime 2 (anonymzied) collapsed into one bucket:")
    print("    Frequency:", anon["individual_daily_frequency"])
    print("    Duration: ", anon["typical_visit_durations"])


