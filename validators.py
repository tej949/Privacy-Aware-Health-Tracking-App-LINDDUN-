"""
Input validation utilities for healthcare application
Validates user registration, health data, patient profiles, medications, and medical history
"""

import re
from datetime import datetime, date


class ValidationError(Exception):
    """Custom exception for validation errors"""
    pass


class HealthDataValidator:
    """Validates health metrics"""
    
    @staticmethod
    def validate_heart_rate(value):
        """Validate heart rate (30-220 bpm)"""
        if value is None:
            return True  # Optional field
        
        try:
            hr = int(value)
            if hr < 30 or hr > 220:
                raise ValidationError("Heart rate must be between 30 and 220 bpm")
            return True
        except ValueError:
            raise ValidationError("Heart rate must be a number")
    
    @staticmethod
    def validate_steps(value):
        """Validate steps count (0-100,000)"""
        if value is None:
            return True  # Optional field
        
        try:
            steps = int(value)
            if steps < 0 or steps > 100000:
                raise ValidationError("Steps must be between 0 and 100,000")
            return True
        except ValueError:
            raise ValidationError("Steps must be a number")
    
    @staticmethod
    def validate_calories(value):
        """Validate calories burned (0-10,000)"""
        if value is None:
            return True  # Optional field
        
        try:
            calories = int(value)
            if calories < 0 or calories > 10000:
                raise ValidationError("Calories must be between 0 and 10,000")
            return True
        except ValueError:
            raise ValidationError("Calories must be a number")
    
    @staticmethod
    def validate_sleep_hours(value):
        """Validate sleep hours (0-24)"""
        if value is None:
            return True  # Optional field
        
        try:
            sleep = float(value)
            if sleep < 0 or sleep > 24:
                raise ValidationError("Sleep hours must be between 0 and 24")
            return True
        except ValueError:
            raise ValidationError("Sleep hours must be a number")
    
    @staticmethod
    def validate_blood_pressure(systolic, diastolic):
        """Validate blood pressure (mmHg)"""
        if systolic is None or diastolic is None:
            return True  # Optional field
        
        try:
            sys = int(systolic)
            dias = int(diastolic)
            
            if sys < 60 or sys > 300:
                raise ValidationError("Systolic BP must be between 60 and 300 mmHg")
            if dias < 40 or dias > 200:
                raise ValidationError("Diastolic BP must be between 40 and 200 mmHg")
            if sys <= dias:
                raise ValidationError("Systolic BP must be greater than Diastolic BP")
            
            return True
        except ValueError:
            raise ValidationError("Blood pressure values must be numbers")
    
    @staticmethod
    def validate_weight(value):
        """Validate weight in kg (20-500)"""
        if value is None:
            return True  # Optional field
        
        try:
            weight = float(value)
            if weight < 20 or weight > 500:
                raise ValidationError("Weight must be between 20 and 500 kg")
            return True
        except ValueError:
            raise ValidationError("Weight must be a number")
    
    @staticmethod
    def validate_temperature(value):
        """Validate body temperature in Celsius (35-42)"""
        if value is None:
            return True  # Optional field
        
        try:
            temp = float(value)
            if temp < 35 or temp > 42:
                raise ValidationError("Temperature must be between 35 and 42°C")
            return True
        except ValueError:
            raise ValidationError("Temperature must be a number")
    
    @staticmethod
    def validate_oxygen_saturation(value):
        """Validate SpO2 percentage (75-100)"""
        if value is None:
            return True  # Optional field
        
        try:
            spo2 = float(value)
            if spo2 < 75 or spo2 > 100:
                raise ValidationError("Oxygen saturation must be between 75% and 100%")
            return True
        except ValueError:
            raise ValidationError("Oxygen saturation must be a number")


class UserValidator:
    """Validates user registration and account data"""
    
    @staticmethod
    def validate_name(name):
        """Validate full name (letters and spaces only, 2-100 chars)"""
        if not name or not isinstance(name, str):
            raise ValidationError("Name is required")
        
        name = name.strip()
        
        if len(name) < 2 or len(name) > 100:
            raise ValidationError("Name must be between 2 and 100 characters")
        
        # Allow letters, spaces, and hyphens
        if not re.match(r"^[A-Za-z\s\-']{2,100}$", name):
            raise ValidationError("Name can only contain letters, spaces, hyphens, and apostrophes")
        
        return True
    
    @staticmethod
    def validate_age(age):
        """Validate age (1-150)"""
        if age is None:
            return True  # Optional field
        
        try:
            age_int = int(age)
            if age_int < 1 or age_int > 150:
                raise ValidationError("Age must be between 1 and 150")
            return True
        except ValueError:
            raise ValidationError("Age must be a number")
    
    @staticmethod
    def validate_email(email):
        """Validate email address"""
        if not email or not isinstance(email, str):
            raise ValidationError("Email is required")
        
        email = email.strip().lower()
        
        # RFC 5322 simplified email regex
        email_regex = r"^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"
        
        if not re.match(email_regex, email):
            raise ValidationError("Invalid email address")
        
        if len(email) > 254:
            raise ValidationError("Email is too long (max 254 characters)")
        
        return True
    
    @staticmethod
    def validate_password(password):
        """
        Validate password strength:
        - Minimum 8 characters
        - At least one uppercase letter
        - At least one lowercase letter
        - At least one digit
        - At least one special character (@$!%*?&)
        """
        if not password or not isinstance(password, str):
            raise ValidationError("Password is required")
        
        if len(password) < 8:
            raise ValidationError("Password must be at least 8 characters long")
        
        if len(password) > 128:
            raise ValidationError("Password is too long (max 128 characters)")
        
        if not re.search(r"[a-z]", password):
            raise ValidationError("Password must contain at least one lowercase letter")
        
        if not re.search(r"[A-Z]", password):
            raise ValidationError("Password must contain at least one uppercase letter")
        
        if not re.search(r"\d", password):
            raise ValidationError("Password must contain at least one digit")
        
        if not re.search(r"[@$!%*?&]", password):
            raise ValidationError("Password must contain at least one special character (@$!%*?&)")
        
        return True
    
    @staticmethod
    def validate_phone(phone):
        """Validate phone number"""
        if phone is None or phone == "":
            return True  # Optional field
        
        if not isinstance(phone, str):
            raise ValidationError("Phone must be a string")
        
        # Remove common separators
        phone_clean = re.sub(r"[\s\-\(\)\.]+", "", phone)
        
        # Should contain only digits and + sign
        if not re.match(r"^\+?[0-9]{7,15}$", phone_clean):
            raise ValidationError("Invalid phone number format")
        
        return True


class PatientProfileValidator:
    """Validates patient profile data"""
    
    @staticmethod
    def validate_gender(gender):
        """Validate gender"""
        if gender is None or gender == "":
            return True  # Optional field
        
        valid_genders = ["Male", "Female", "Other", "Prefer not to say"]
        if gender not in valid_genders:
            raise ValidationError(f"Gender must be one of: {', '.join(valid_genders)}")
        
        return True
    
    @staticmethod
    def validate_date_of_birth(dob):
        """Validate date of birth"""
        if dob is None or dob == "":
            return True  # Optional field
        
        try:
            if isinstance(dob, str):
                dob_date = datetime.strptime(dob, "%Y-%m-%d").date()
            else:
                dob_date = dob
            
            today = date.today()
            age = today.year - dob_date.year - ((today.month, today.day) < (dob_date.month, dob_date.day))
            
            if age < 0 or age > 150:
                raise ValidationError("Invalid date of birth (person must be between 0 and 150 years old)")
            
            if dob_date > today:
                raise ValidationError("Date of birth cannot be in the future")
            
            return True
        except ValueError:
            raise ValidationError("Invalid date format (use YYYY-MM-DD)")
    
    @staticmethod
    def validate_blood_type(blood_type):
        """Validate blood type"""
        if blood_type is None or blood_type == "":
            return True  # Optional field
        
        valid_types = ["O+", "O-", "A+", "A-", "B+", "B-", "AB+", "AB-"]
        if blood_type not in valid_types:
            raise ValidationError(f"Invalid blood type. Must be one of: {', '.join(valid_types)}")
        
        return True
    
    @staticmethod
    def validate_address(address):
        """Validate address"""
        if address is None or address == "":
            return True  # Optional field
        
        if not isinstance(address, str):
            raise ValidationError("Address must be a string")
        
        if len(address) < 5 or len(address) > 255:
            raise ValidationError("Address must be between 5 and 255 characters")
        
        return True
    
    @staticmethod
    def validate_allergies(allergies):
        """Validate allergies field"""
        if allergies is None or allergies == "":
            return True  # Optional field
        
        if not isinstance(allergies, str):
            raise ValidationError("Allergies must be a string")
        
        if len(allergies) > 500:
            raise ValidationError("Allergies field too long (max 500 characters)")
        
        return True
    
    @staticmethod
    def validate_chronic_conditions(conditions):
        """Validate chronic conditions field"""
        if conditions is None or conditions == "":
            return True  # Optional field
        
        if not isinstance(conditions, str):
            raise ValidationError("Chronic conditions must be a string")
        
        if len(conditions) > 500:
            raise ValidationError("Chronic conditions field too long (max 500 characters)")
        
        return True


class MedicationValidator:
    """Validates medication data"""
    
    @staticmethod
    def validate_medication_name(name):
        """Validate medication name"""
        if not name or not isinstance(name, str):
            raise ValidationError("Medication name is required")
        
        name = name.strip()
        
        if len(name) < 2 or len(name) > 200:
            raise ValidationError("Medication name must be between 2 and 200 characters")
        
        return True
    
    @staticmethod
    def validate_dosage(dosage):
        """Validate dosage"""
        if dosage is None or dosage == "":
            return True  # Optional field
        
        if not isinstance(dosage, str):
            raise ValidationError("Dosage must be a string")
        
        if len(dosage) > 100:
            raise ValidationError("Dosage too long (max 100 characters)")
        
        return True
    
    @staticmethod
    def validate_frequency(frequency):
        """Validate frequency"""
        if frequency is None or frequency == "":
            return True  # Optional field
        
        if not isinstance(frequency, str):
            raise ValidationError("Frequency must be a string")
        
        if len(frequency) > 100:
            raise ValidationError("Frequency too long (max 100 characters)")
        
        return True
    
    @staticmethod
    def validate_route(route):
        """Validate administration route"""
        if route is None or route == "":
            return True  # Optional field
        
        valid_routes = ["Oral", "Injectable", "Topical", "Inhaled", "Intravenous", "Intramuscular"]
        if route not in valid_routes:
            raise ValidationError(f"Invalid route. Must be one of: {', '.join(valid_routes)}")
        
        return True


class MedicalHistoryValidator:
    """Validates medical history data"""
    
    @staticmethod
    def validate_condition(condition):
        """Validate condition name"""
        if not condition or not isinstance(condition, str):
            raise ValidationError("Condition is required")
        
        condition = condition.strip()
        
        if len(condition) < 2 or len(condition) > 200:
            raise ValidationError("Condition must be between 2 and 200 characters")
        
        return True
    
    @staticmethod
    def validate_category(category):
        """Validate medical history category"""
        if category is None or category == "":
            raise ValidationError("Category is required")
        
        valid_categories = ["Diagnosis", "Procedure", "Surgery", "Hospitalization", "Treatment"]
        if category not in valid_categories:
            raise ValidationError(f"Invalid category. Must be one of: {', '.join(valid_categories)}")
        
        return True
    
    @staticmethod
    def validate_medical_date(event_date):
        """Validate medical event date"""
        if event_date is None or event_date == "":
            return True  # Optional field
        
        try:
            if isinstance(event_date, str):
                date_obj = datetime.strptime(event_date, "%Y-%m-%d").date()
            else:
                date_obj = event_date
            
            today = date.today()
            
            if date_obj > today:
                raise ValidationError("Event date cannot be in the future")
            
            # Check if date is too far in past (> 150 years)
            if (today.year - date_obj.year) > 150:
                raise ValidationError("Event date is too far in the past")
            
            return True
        except ValueError:
            raise ValidationError("Invalid date format (use YYYY-MM-DD)")


# Composite validators

def validate_registration_data(data):
    """Validate all registration form data"""
    errors = []
    
    try:
        UserValidator.validate_name(data.get('name'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        UserValidator.validate_age(data.get('age'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        UserValidator.validate_email(data.get('email'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        UserValidator.validate_password(data.get('password'))
    except ValidationError as e:
        errors.append(str(e))
    
    return errors


def validate_health_data(data):
    """Validate health data inputs"""
    errors = []
    
    try:
        HealthDataValidator.validate_heart_rate(data.get('heart_rate'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        HealthDataValidator.validate_steps(data.get('steps'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        HealthDataValidator.validate_calories(data.get('calories'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        HealthDataValidator.validate_sleep_hours(data.get('sleep_hours'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        HealthDataValidator.validate_blood_pressure(
            data.get('blood_pressure_systolic'),
            data.get('blood_pressure_diastolic')
        )
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        HealthDataValidator.validate_weight(data.get('weight'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        HealthDataValidator.validate_temperature(data.get('temperature'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        HealthDataValidator.validate_oxygen_saturation(data.get('oxygen_saturation'))
    except ValidationError as e:
        errors.append(str(e))
    
    return errors


def validate_patient_profile(data):
    """Validate patient profile data"""
    errors = []
    
    try:
        PatientProfileValidator.validate_gender(data.get('gender'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        PatientProfileValidator.validate_date_of_birth(data.get('date_of_birth'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        PatientProfileValidator.validate_blood_type(data.get('blood_type'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        UserValidator.validate_phone(data.get('phone'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        PatientProfileValidator.validate_address(data.get('address'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        PatientProfileValidator.validate_allergies(data.get('allergies'))
    except ValidationError as e:
        errors.append(str(e))
    
    try:
        PatientProfileValidator.validate_chronic_conditions(data.get('chronic_conditions'))
    except ValidationError as e:
        errors.append(str(e))
    
    return errors
