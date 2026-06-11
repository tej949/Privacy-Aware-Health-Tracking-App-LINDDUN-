# Database Structure Documentation

## Overview
The healthcare application now has a comprehensive database schema to store and manage all patient data, eliminating hard-coded values. All patient information is persistently stored in SQLite.

---

## Database Tables

### 1. **User Model** (Main Patient Account)
Stores basic user authentication and quick health metrics.

**Fields:**
- `id` (Primary Key)
- `name` - Patient's full name
- `age` - Age
- `email` - Unique email address
- `password` - Hashed password
- `heart_rate` - Quick reference heart rate
- `steps` - Quick reference steps count
- `calories` - Quick reference calorie count
- `sleep_hours` - Quick reference sleep duration
- Privacy & Security fields (encryption_enabled, pseudonymization_enabled, etc.)
- Audit fields (created_at, last_activity)
- `is_admin` - Admin flag
- Timestamps and tracking fields

**Relationships:**
- One-to-One: `PatientProfile`
- One-to-Many: `HealthRecord`, `ActivityLog`, `Medication`, `MedicalHistory`, `Mitigation`

---

### 2. **PatientProfile Model** (Extended Demographics)
Stores comprehensive demographic and medical profile information.

**Fields:**
- `id` (Primary Key)
- `user_id` (Foreign Key to User)
- **Demographics:**
  - `gender` - Male/Female/Other
  - `date_of_birth` - Patient DOB
  - `blood_type` - Blood type (O+, A-, etc.)
- **Contact Information:**
  - `phone` - Phone number
  - `address` - Street address
  - `city`, `state`, `postal_code`, `country` - Location details
- **Emergency Contact:**
  - `emergency_contact_name`
  - `emergency_contact_phone`
  - `emergency_contact_relation`
- **Medical Information:**
  - `allergies` - Known allergies
  - `chronic_conditions` - Ongoing conditions (e.g., Diabetes, Hypertension)
- **Insurance:**
  - `insurance_provider` - Insurance company name
  - `insurance_id` - Policy number
- **Preferences:**
  - `preferred_language` - Preferred language
  - `notifications_enabled` - Notification preference
- `created_at`, `updated_at` - Timestamps

---

### 3. **HealthRecord Model** (Time-Series Health Data)
Stores individual health measurements over time, allowing trend analysis.

**Fields:**
- `id` (Primary Key)
- `user_id` (Foreign Key to User)
- **Health Metrics:**
  - `heart_rate` - Beats per minute
  - `steps` - Daily step count
  - `calories` - Calories burned
  - `sleep_hours` - Hours slept
  - `blood_pressure_systolic` - BP systolic reading (e.g., 120)
  - `blood_pressure_diastolic` - BP diastolic reading (e.g., 80)
  - `blood_glucose` - Blood glucose level (mg/dL)
  - `weight` - Body weight (kg)
  - `temperature` - Body temperature (°C)
  - `oxygen_saturation` - SpO2 percentage
- `recorded_at` - When the measurement was taken
- `device` - Device used (Apple Watch, Fitbit, etc.)
- `notes` - Additional notes about the reading

**Example Entry:**
```
user_id: 5
heart_rate: 72
steps: 8500
sleep_hours: 7.5
blood_pressure_systolic: 120
blood_pressure_diastolic: 80
recorded_at: 2026-06-11 14:30:00
device: Apple Watch
```

---

### 4. **Medication Model** (Active & Historical Medications)
Stores patient medications for complete medication history.

**Fields:**
- `id` (Primary Key)
- `user_id` (Foreign Key to User)
- `name` - Medication name (Aspirin, Metformin, etc.)
- `dosage` - Dose (500mg, 10units, etc.)
- `frequency` - How often (Twice daily, Once at bedtime)
- `route` - Administration method (Oral, Injectable, Topical, Inhaled)
- `start_date` - When patient started medication
- `end_date` - When patient stopped (NULL if ongoing)
- `is_active` - Boolean flag for active medications
- `reason` - Why prescribed (Hypertension, Diabetes, etc.)
- `side_effects` - Known side effects
- `pharmacy` - Pharmacy name
- `created_at` - Record creation date

---

### 5. **MedicalHistory Model** (Diagnoses, Procedures, Hospitalizations)
Tracks past medical events and procedures.

**Fields:**
- `id` (Primary Key)
- `user_id` (Foreign Key to User)
- `condition` - Condition/diagnosis (Pneumonia, Appendicitis)
- `category` - Type (Diagnosis, Procedure, Surgery, Hospitalization)
- `date` - When it occurred
- `description` - Detailed description
- `hospital` - Hospital/clinic name
- `physician` - Doctor name
- `treatment` - Treatment provided
- `outcome` - Result/outcome
- `resolved` - Boolean for resolution status
- `resolution_date` - When condition resolved
- `created_at` - Record creation date

---

## API Endpoints

### Patient Profile Management
```
GET  /api/patient-profile          → Get patient demographics
POST /api/patient-profile          → Update patient demographics
```

### Health Records
```
GET  /api/health-records           → Get all health records
POST /api/health-records           → Add new health record
```

### Medications
```
GET  /api/medications              → Get active medications
POST /api/medications              → Add new medication
```

### Medical History
```
GET  /api/medical-history          → Get medical history
POST /api/medical-history          → Add new medical history entry
```

---

## User Interface Pages

### 1. **Patient Profile Page** (`/patient-profile`)
Comprehensive interface for managing all patient data with 4 tabs:

#### Tab 1: Demographics
- Personal information (Name, Email, Gender, DOB, Blood Type)
- Contact information (Phone, Address, City, State, etc.)
- Medical information (Allergies, Chronic Conditions)
- Emergency contact information

#### Tab 2: Health Records
- Add new health metrics
- View recent health records in time-series format
- Track: HR, Steps, Calories, Sleep, BP, Weight, Temperature, SpO2

#### Tab 3: Medications
- Add new medications with details
- View active medications
- Track: Name, Dosage, Frequency, Route, Reason

#### Tab 4: Medical History
- Add new medical events
- View complete history
- Track: Diagnosis, Procedures, Surgeries, Hospitalizations

---

## Data Flow

### Registration Process
```
1. User registers with name, email, password, health data
   ↓
2. User record created in User table
   ↓
3. PatientProfile created (empty, ready for update)
   ↓
4. Initial HealthRecord created (if health data provided)
   ↓
5. User directed to login
```

### Patient Data Update
```
1. User logs in
   ↓
2. Navigates to Patient Profile page
   ↓
3. Updates demographics, adds health records, medications, etc.
   ↓
4. Data saved to respective database tables
   ↓
5. Privacy engine analyzes data from database (not hard-coded)
   ↓
6. Dashboard displays real-time metrics from database
```

---

## Sample API Calls

### Add Health Record
```json
POST /api/health-records
{
  "heart_rate": 72,
  "steps": 8500,
  "calories": 2400,
  "sleep_hours": 7.5,
  "blood_pressure_systolic": 120,
  "blood_pressure_diastolic": 80,
  "weight": 75.5,
  "device": "Apple Watch",
  "notes": "Feeling good today"
}
```

### Add Medication
```json
POST /api/medications
{
  "name": "Aspirin",
  "dosage": "500mg",
  "frequency": "Twice daily",
  "route": "Oral",
  "reason": "Pain relief",
  "start_date": "2026-06-01"
}
```

### Add Medical History
```json
POST /api/medical-history
{
  "condition": "Pneumonia",
  "category": "Diagnosis",
  "date": "2025-12-15",
  "description": "Severe pneumonia requiring hospitalization",
  "hospital": "Central Medical Center",
  "physician": "Dr. Smith",
  "treatment": "Antibiotics and oxygen therapy",
  "outcome": "Recovered"
}
```

### Update Patient Demographics
```json
POST /api/patient-profile
{
  "gender": "Male",
  "date_of_birth": "1990-05-15",
  "blood_type": "O+",
  "phone": "+1-555-1234",
  "address": "123 Main Street",
  "city": "New York",
  "state": "NY",
  "postal_code": "10001",
  "country": "USA",
  "allergies": "Penicillin",
  "chronic_conditions": "Hypertension, Type 2 Diabetes",
  "emergency_contact_name": "John Doe",
  "emergency_contact_phone": "+1-555-5678",
  "emergency_contact_relation": "Brother"
}
```

---

## Benefits of This Structure

✅ **No Hard-Coded Data**: All patient data is stored in database
✅ **Scalability**: Supports unlimited patients and records
✅ **Time-Series Analysis**: Health records tracked over time for trends
✅ **DPDP Compliance**: Secure storage with encryption support
✅ **Audit Trail**: All data timestamped for accountability
✅ **Privacy-First**: Each patient's data isolated and protected
✅ **Real-Time Updates**: Dashboard pulls live data from database
✅ **Comprehensive History**: Complete medical history and medications
✅ **Emergency Information**: Emergency contacts readily available
✅ **Insurance Tracking**: Support for insurance information

---

## Database Initialization

When the application starts, all tables are created automatically:

```python
with app.app_context():
    db.create_all()  # Creates all tables
```

No migration scripts needed - the ORM handles table creation!

---

## Next Steps

1. ✅ Database schema created with 5 specialized tables
2. ✅ API endpoints created for all data management
3. ✅ Patient Profile UI page created for data entry
4. ✅ Patient data auto-created on registration
5. ✅ Dashboard link added for easy access
6. 📋 Consider adding:
   - Data export (CSV/PDF)
   - Data backup functionality
   - Advanced analytics/trend reporting
   - Integration with wearable devices
   - Mobile app support
