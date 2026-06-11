# Database Setup & Testing Guide

## 🚀 Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

**Dependencies installed:**
- Flask==3.0.0
- Flask-SQLAlchemy==3.1.1
- SQLAlchemy==2.0.23
- Werkzeug==3.0.1
- reportlab==4.0.7
- pycryptodome==3.19.0

### 2. Run the Application
```bash
python app.py
```

The application will automatically:
- Create SQLite database (`database.db`)
- Initialize all tables
- Create an admin user

**Access:** http://localhost:5000

---

## 📊 Database Tables Created

| Table | Purpose | Records |
|-------|---------|---------|
| `user` | Patient accounts | 1 per patient |
| `patient_profile` | Demographics | 1 per patient |
| `health_record` | Health metrics | Many per patient |
| `medication` | Active medications | Many per patient |
| `medical_history` | Past conditions/procedures | Many per patient |
| `activity_log` | Audit trail | Many per patient |
| `mitigation` | Privacy mitigations | Many per patient |

---

## 🔄 Data Flow Examples

### Example 1: Patient Registration → Database Storage

```
1. User submits registration form:
   - Name: "John Smith"
   - Email: "john@example.com"
   - Age: "35"
   - Heart Rate: "72"
   - Steps: "8500"
   - Calories: "2400"
   - Sleep Hours: "7.5"

2. Backend creates records:
   ✓ User record created with health metrics
   ✓ PatientProfile record created (empty)
   ✓ HealthRecord created with initial metrics
   ✓ User redirected to login

3. Dashboard displays:
   → Real-time data from database
   → Privacy scores calculated from database values
   → All metrics persistent across sessions
```

### Example 2: Patient Updates Demographics

```
1. User navigates to /patient-profile
2. Loads data from GET /api/patient-profile
3. Updates form with data from database
4. User fills additional information:
   - Gender: "Male"
   - Blood Type: "O+"
   - Phone: "+1-555-1234"
   - Allergies: "Penicillin"
   - Chronic Conditions: "Hypertension"

5. Clicks "Save Demographics"
6. POST request to /api/patient-profile
7. PatientProfile record updated in database
8. Success message displayed
```

### Example 3: Adding Health Records Over Time

```
Day 1 (2026-06-01):
POST /api/health-records
{
  "heart_rate": 72,
  "steps": 8500,
  "sleep_hours": 7.5
}
✓ HealthRecord #1 created

Day 2 (2026-06-02):
POST /api/health-records
{
  "heart_rate": 75,
  "steps": 9200,
  "sleep_hours": 7.0
}
✓ HealthRecord #2 created

Day 3 (2026-06-03):
POST /api/health-records
{
  "heart_rate": 70,
  "steps": 7800,
  "sleep_hours": 8.0
}
✓ HealthRecord #3 created

GET /api/health-records
→ Returns all 3 records with trends
```

---

## 🧪 Testing the Database

### Test 1: Create Admin User
```
Email: admin@healthcare.com
Password: admin123
```

**Expected Result:**
- User created in database
- PatientProfile created automatically
- Can login successfully

### Test 2: Register New Patient
1. Go to http://localhost:5000/register
2. Fill form with sample data:
   ```
   Name: Jane Doe
   Age: 28
   Email: jane@example.com
   Password: testpass123
   Heart Rate: 68
   Steps: 9500
   Calories: 2100
   Sleep Hours: 8
   ```
3. Click Register
4. Verify database entries created

### Test 3: Login and View Dashboard
1. Login with new credentials
2. Dashboard should display:
   - Real-time privacy scores (from database)
   - Health metrics (from database)
   - DPDP compliance scores (calculated from database)

### Test 4: Add Patient Demographics
1. Click "👤 Patient Profile" in sidebar
2. Click "Demographics" tab
3. Fill in information:
   - Gender: Female
   - Blood Type: A+
   - Phone: +1-555-1234
   - Address: 123 Main St
   - Allergies: Shellfish, Latex
   - Emergency Contact: Maria Smith (+1-555-5678)
4. Click "Save Demographics"
5. Verify success message

### Test 5: Add Health Records
1. In Patient Profile → "Health Records" tab
2. Enter metrics:
   - Heart Rate: 75
   - Steps: 8200
   - Calories: 2300
   - Sleep: 7
   - BP: 120/80
3. Click "Add Record"
4. View in "Recent Records" list

### Test 6: Add Medications
1. In Patient Profile → "Medications" tab
2. Enter medication:
   - Name: Aspirin
   - Dosage: 500mg
   - Frequency: Twice daily
   - Route: Oral
   - Reason: Pain relief
3. Click "Add Medication"
4. Verify in "Current Medications" list

### Test 7: Add Medical History
1. In Patient Profile → "Medical History" tab
2. Add event:
   - Condition: Flu
   - Category: Diagnosis
   - Date: 2025-06-01
   - Description: Severe flu with fever
   - Hospital: City Medical Center
3. Click "Add to History"
4. Verify in history list

---

## 📈 API Endpoint Testing

### Using curl:

**Get Patient Profile:**
```bash
curl -X GET http://localhost:5000/api/patient-profile \
  -H "Cookie: session=YOUR_SESSION_ID"
```

**Add Health Record:**
```bash
curl -X POST http://localhost:5000/api/health-records \
  -H "Content-Type: application/json" \
  -H "Cookie: session=YOUR_SESSION_ID" \
  -d '{
    "heart_rate": 72,
    "steps": 8500,
    "sleep_hours": 7.5
  }'
```

**Get Medications:**
```bash
curl -X GET http://localhost:5000/api/medications \
  -H "Cookie: session=YOUR_SESSION_ID"
```

**Get Medical History:**
```bash
curl -X GET http://localhost:5000/api/medical-history \
  -H "Cookie: session=YOUR_SESSION_ID"
```

---

## 🗄️ Database Files

**Location:** `c:\Users\USER\OneDrive\Desktop\privacy-health-app - Copy\`

**Files:**
- `database.db` - SQLite database (auto-created on first run)
- `app.py` - Flask application with database models
- `privacy_engine.py` - Privacy analysis using database data
- `encryption_engine.py` - AES-256 encryption for sensitive fields

---

## ✅ Verification Checklist

- [ ] Application starts without errors
- [ ] Admin user created successfully
- [ ] Can register new patient
- [ ] Patient data saved to database
- [ ] Patient profile page loads
- [ ] Can add demographics (saved to database)
- [ ] Can add health records (saved to database)
- [ ] Can add medications (saved to database)
- [ ] Can add medical history (saved to database)
- [ ] Dashboard displays real-time data from database
- [ ] Privacy scores calculated from database values
- [ ] Encryption demo page functional
- [ ] PDF reports generate successfully

---

## 🔐 Security Features

✅ **Password Hashing**: Werkzeug security
✅ **Session Management**: Flask sessions
✅ **Data Encryption**: AES-256-CBC support
✅ **DPDP Compliance**: All principles implemented
✅ **Audit Logging**: Activity tracking
✅ **Access Control**: Login required for sensitive routes
✅ **SQL Injection Protection**: SQLAlchemy ORM

---

## 📝 Common Tasks

### Export Patient Data
```python
# From Python shell
from app import db, User, PatientProfile, HealthRecord

user = User.query.filter_by(email='john@example.com').first()
profile = PatientProfile.query.filter_by(user_id=user.id).first()
records = HealthRecord.query.filter_by(user_id=user.id).all()

# Access any field
print(f"Name: {user.name}")
print(f"Blood Type: {profile.blood_type}")
print(f"Latest HR: {records[0].heart_rate}")
```

### Query Database Directly
```bash
# Open SQLite CLI
sqlite3 database.db

# View tables
.tables

# Query users
SELECT id, name, email FROM user;

# Query patient profiles
SELECT * FROM patient_profile;

# Query health records
SELECT * FROM health_record;
```

### Reset Database
```bash
# Delete existing database
rm database.db

# Restart application
python app.py

# Application recreates all tables
```

---

## 🐛 Troubleshooting

**Issue:** Database file not created
- **Solution:** Ensure Flask app has write permissions to directory

**Issue:** Tables not being created
- **Solution:** Check that `db.create_all()` is called in initialization block

**Issue:** Data not persisting after logout
- **Solution:** Verify `db.session.commit()` is called after updates

**Issue:** Foreign key errors
- **Solution:** Ensure user exists before creating related records (PatientProfile, etc.)

---

## 📚 Documentation

For more details, see:
- `DATABASE_STRUCTURE.md` - Complete schema documentation
- `IMPLEMENTATION_SUMMARY.md` - Application overview
- `QUICKSTART.md` - User guide
- `LINDDUN_EXPLANATION.md` - Privacy threat modeling

---

## ✨ Next Steps

1. ✅ Database structured for persistent storage
2. ✅ All patient data stored in database (no hard-coding)
3. ✅ Patient Profile UI created for data management
4. ✅ API endpoints created for CRUD operations
5. 📋 Future enhancements:
   - Data export functionality
   - Advanced reporting/analytics
   - Wearable device integration
   - Mobile app API
   - Data backup & disaster recovery
