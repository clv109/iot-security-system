from flask import Flask
from flask_sqlalchemy import SQLAlchemy
import sqlite3

db_path = os.path.join(basedir, 'surveillance.db')

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + db_path

# Initialize Database & SocketIO
db = SQLAlchemy(app)





# Establish synthetic_injections table
class Synthetic_Injections(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.now)
    status = db.Column(db.String(50), nullable=False)
    image_path = db.Column(db.String(200))
    # Tracks excatly who was seen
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



# Logging entries to synthetic_injections table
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
                "INSERT INTO synthetic_injections (timestamp, status, image_path, person_name, duration_seconds) VALUES (?, ?, ?, ?, ?)",
                (now, status, image_path, person_name, 0.0)
            )
            row_id = cursor.lastrowid
        except sqlite3.OperationalError:
            try:
                cursor.execute(
                    "INSERT INTO synthetic_injections (timestamp, status, image_path, person_name) VALUES (?, ?, ?, ?)",
                    (now, status, image_path, person_name)
                )
                row_id = cursor.lastrowid
            except sqlite3.OperationalError:
                cursor.execute(
                    "INSERT INTO synthetic_injections (timestamp, status, image_path) VALUES (?, ?, ?)",
                    (now, status, image_path)
                )
                row_id = cursor.lastrowid
            
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[ERROR] Database write failed: {e}")
    
    return row_id










with app.app_context():
    db.create_all()


