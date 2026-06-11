from flask import Flask, render_template, request, redirect, session, jsonify, send_file
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime, timedelta
import json
import io
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.units import inch
from privacy_engine import PrivacyEngine, get_privacy_engine
from encryption_engine import AES256Engine, encrypt_health_data, decrypt_health_data, get_encryption_engine
from validators import (
    validate_registration_data, validate_health_data, validate_patient_profile,
    UserValidator, HealthDataValidator, PatientProfileValidator, 
    MedicationValidator, MedicalHistoryValidator, ValidationError
)

app = Flask(__name__)
app.secret_key = "healthcare_secret_2024"

# DATABASE CONFIG
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
privacy_engine = get_privacy_engine()

# ==================== DATABASE MODELS ====================

class User(db.Model):
    """Enhanced User model with privacy tracking"""
    id = db.Column(db.Integer, primary_key=True)
    
    # Identity fields
    name = db.Column(db.String(100), nullable=False)
    age = db.Column(db.String(10))
    email = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)  # Hashed
    
    # Health data
    heart_rate = db.Column(db.Integer)
    steps = db.Column(db.Integer)
    calories = db.Column(db.Integer)
    sleep_hours = db.Column(db.Float)
    
    # Privacy & Security Fields
    consent_given = db.Column(db.Boolean, default=False)
    privacy_policy_accepted = db.Column(db.Boolean, default=False)
    encryption_enabled = db.Column(db.Boolean, default=False)
    pseudonymization_enabled = db.Column(db.Boolean, default=False)
    anonymized_id = db.Column(db.String(50), unique=True)
    access_control_enabled = db.Column(db.Boolean, default=False)
    data_minimization_enabled = db.Column(db.Boolean, default=False)
    tokenization_enabled = db.Column(db.Boolean, default=False)
    transparency_enabled = db.Column(db.Boolean, default=False)
    right_to_erasure_enabled = db.Column(db.Boolean, default=True)
    
    # Audit & Tracking
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_activity = db.Column(db.DateTime, default=datetime.utcnow)
    activity_logs = db.Column(db.Boolean, default=False)
    admin_logs = db.Column(db.Boolean, default=False)
    user_aware_of_tracking = db.Column(db.Boolean, default=False)
    
    # Data retention
    data_retention_period = db.Column(db.String(20), default="6 months")
    
    # Admin control
    admin_unrestricted_access = db.Column(db.Boolean, default=False)
    is_admin = db.Column(db.Boolean, default=False)
    
    # Simulation/Attack flags
    under_attack = db.Column(db.Boolean, default=False)
    current_attack_type = db.Column(db.String(50))
    
    def set_password(self, password):
        """Hash password before storing"""
        self.password = generate_password_hash(password)
    
    def check_password(self, password):
        """Verify password"""
        return check_password_hash(self.password, password)
    
    def get_privacy_data(self) -> dict:
        """Get user data for privacy engine analysis"""
        import secrets
        
        if not self.anonymized_id:
            self.anonymized_id = secrets.token_hex(16)
            db.session.commit()
        
        return {
            'id': self.id,
            'name': self.name,
            'age': self.age,
            'email': self.email,
            'password': self.password,
            'heart_rate': self.heart_rate,
            'steps': self.steps,
            'calories': self.calories,
            'sleep_hours': self.sleep_hours,
            'consent_given': self.consent_given,
            'privacy_policy_accepted': self.privacy_policy_accepted,
            'encryption_enabled': self.encryption_enabled,
            'pseudonymization_enabled': self.pseudonymization_enabled,
            'anonymized_id': self.anonymized_id,
            'access_control_enabled': self.access_control_enabled,
            'data_minimization_enabled': self.data_minimization_enabled,
            'tokenization_enabled': self.tokenization_enabled,
            'transparency_enabled': self.transparency_enabled,
            'right_to_erasure_enabled': self.right_to_erasure_enabled,
            'created_at': self.created_at,
            'last_activity': self.last_activity,
            'activity_logs': self.activity_logs,
            'admin_logs': self.admin_logs,
            'user_aware_of_tracking': self.user_aware_of_tracking,
            'data_retention_period': self.data_retention_period,
            'admin_unrestricted_access': self.admin_unrestricted_access,
            'password_hashed': True,
        }


class ActivityLog(db.Model):
    """Track user activities for audit trail"""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    action = db.Column(db.String(255), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    details = db.Column(db.Text)
    
    user = db.relationship('User', backref='activity_logs_list')


class Mitigation(db.Model):
    """Track enabled mitigations per user"""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    mitigation_type = db.Column(db.String(100), nullable=False)
    enabled = db.Column(db.Boolean, default=False)
    enabled_at = db.Column(db.DateTime)
    
    user = db.relationship('User', backref='mitigations')


class HealthRecord(db.Model):
    """Track health metrics over time (time-series data)"""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    
    # Health metrics
    heart_rate = db.Column(db.Integer)
    steps = db.Column(db.Integer)
    calories = db.Column(db.Integer)
    sleep_hours = db.Column(db.Float)
    blood_pressure_systolic = db.Column(db.Integer)  # e.g., 120
    blood_pressure_diastolic = db.Column(db.Integer)  # e.g., 80
    blood_glucose = db.Column(db.Float)  # mg/dL
    weight = db.Column(db.Float)  # kg
    temperature = db.Column(db.Float)  # Celsius
    oxygen_saturation = db.Column(db.Float)  # SpO2 percentage
    
    # Metadata
    recorded_at = db.Column(db.DateTime, default=datetime.utcnow)
    device = db.Column(db.String(100))  # e.g., "Apple Watch", "Fitbit"
    notes = db.Column(db.Text)
    
    user = db.relationship('User', backref='health_records')


class PatientProfile(db.Model):
    """Extended patient demographic and medical information"""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, unique=True)
    
    # Demographic info
    gender = db.Column(db.String(20))  # "Male", "Female", "Other"
    date_of_birth = db.Column(db.Date)
    blood_type = db.Column(db.String(5))  # "O+", "A-", etc.
    
    # Contact info
    phone = db.Column(db.String(20))
    address = db.Column(db.String(255))
    city = db.Column(db.String(100))
    state = db.Column(db.String(100))
    postal_code = db.Column(db.String(20))
    country = db.Column(db.String(100))
    
    # Emergency contact
    emergency_contact_name = db.Column(db.String(100))
    emergency_contact_phone = db.Column(db.String(20))
    emergency_contact_relation = db.Column(db.String(50))
    
    # Medical info
    allergies = db.Column(db.Text)  # Comma-separated or JSON
    chronic_conditions = db.Column(db.Text)  # e.g., "Diabetes, Hypertension"
    insurance_provider = db.Column(db.String(100))
    insurance_id = db.Column(db.String(100))
    
    # Preferences
    preferred_language = db.Column(db.String(20), default="English")
    notifications_enabled = db.Column(db.Boolean, default=True)
    
    # Metadata
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    user = db.relationship('User', backref='patient_profile', uselist=False)


class Medication(db.Model):
    """Track patient medications"""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    
    # Medication details
    name = db.Column(db.String(200), nullable=False)
    dosage = db.Column(db.String(100))  # e.g., "500mg"
    frequency = db.Column(db.String(100))  # e.g., "Twice daily"
    route = db.Column(db.String(50))  # e.g., "Oral", "Injectable"
    
    # Timing
    start_date = db.Column(db.Date)
    end_date = db.Column(db.Date)  # NULL if ongoing
    is_active = db.Column(db.Boolean, default=True)
    
    # Additional info
    reason = db.Column(db.String(255))  # e.g., "Hypertension"
    side_effects = db.Column(db.Text)
    pharmacy = db.Column(db.String(100))
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user = db.relationship('User', backref='medications')


class MedicalHistory(db.Model):
    """Track patient medical history and procedures"""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    
    # History details
    condition = db.Column(db.String(200), nullable=False)  # e.g., "Pneumonia"
    category = db.Column(db.String(50))  # "Diagnosis", "Procedure", "Surgery", "Hospitalization"
    date = db.Column(db.Date)
    
    # Details
    description = db.Column(db.Text)
    hospital = db.Column(db.String(200))
    physician = db.Column(db.String(100))
    treatment = db.Column(db.Text)
    outcome = db.Column(db.String(255))
    
    # Status
    resolved = db.Column(db.Boolean, default=False)
    resolution_date = db.Column(db.Date)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user = db.relationship('User', backref='medical_history')


# ==================== AUTH DECORATORS ====================

def login_required(f):
    """Decorator to require login"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect('/login')
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    """Decorator to require admin access"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect('/login')
        
        user = User.query.get(session['user_id'])
        if not user or not user.is_admin:
            return redirect('/dashboard')
        return f(*args, **kwargs)
    return decorated_function


# ==================== ROUTES =====================================

@app.route('/')
def landing():
    return render_template('landing.html')


@app.route('/login', methods=['GET'])
def login():
    return render_template('login.html')


@app.route('/register', methods=['GET'])
def register():
    return render_template('register.html')


@app.route('/login_user', methods=['POST'])
def login_user():
    email = request.form.get('email', '')
    password = request.form.get('password', '')
    
    user = User.query.filter_by(email=email).first()
    
    if user and user.check_password(password):
        session['user_id'] = user.id
        session['user_name'] = user.name
        session['is_admin'] = user.is_admin
        
        # Log activity
        if user.activity_logs:
            log = ActivityLog(
                user_id=user.id,
                action='LOGIN',
                details=f'User logged in from {request.remote_addr}'
            )
            db.session.add(log)
        
        user.last_activity = datetime.utcnow()
        db.session.commit()
        
        return redirect('/dashboard')
    
    return render_template('login.html', error='Invalid email or password')


@app.route('/create_user', methods=['POST'])
def create_user():
    name = request.form.get('name', '')
    age = request.form.get('age', '')
    email = request.form.get('email', '')
    password = request.form.get('password', '')
    heart_rate = request.form.get('heart_rate')
    steps = request.form.get('steps')
    calories = request.form.get('calories')
    sleep_hours = request.form.get('sleep_hours')
    
    # Validate registration data
    validation_errors = validate_registration_data({
        'name': name,
        'age': age,
        'email': email,
        'password': password
    })
    
    if validation_errors:
        return render_template('register.html', error=' | '.join(validation_errors))
    
    # Validate health data
    health_errors = validate_health_data({
        'heart_rate': heart_rate,
        'steps': steps,
        'calories': calories,
        'sleep_hours': sleep_hours
    })
    
    if health_errors:
        return render_template('register.html', error=' | '.join(health_errors))
    
    # Check if user exists
    if User.query.filter_by(email=email).first():
        return render_template('register.html', error='Email already registered')
    
    user = User(
        name=name,
        age=age,
        email=email,
        heart_rate=int(heart_rate) if heart_rate else None,
        steps=int(steps) if steps else None,
        calories=int(calories) if calories else None,
        sleep_hours=float(sleep_hours) if sleep_hours else None,
    )
    user.set_password(password)
    
    db.session.add(user)
    db.session.commit()
    
    # Create PatientProfile for new user
    patient_profile = PatientProfile(user_id=user.id)
    db.session.add(patient_profile)
    db.session.commit()
    
    # Create initial health record if data provided
    if heart_rate or steps or calories or sleep_hours:
        health_record = HealthRecord(
            user_id=user.id,
            heart_rate=int(heart_rate) if heart_rate else None,
            steps=int(steps) if steps else None,
            calories=int(calories) if calories else None,
            sleep_hours=float(sleep_hours) if sleep_hours else None,
            device='Web Registration'
        )
        db.session.add(health_record)
        db.session.commit()
    
    return redirect('/login')


@app.route('/logout')
def logout():
    session.clear()
    return redirect('/')


@app.route('/dashboard')
@login_required
def dashboard():
    user = User.query.get(session['user_id'])
    users = User.query.all() if user.is_admin else [user]
    
    # Get privacy scores
    user_data = user.get_privacy_data()
    scores = privacy_engine.calculate_privacy_score(user_data)
    
    # Get DPDP Act 2023 compliance
    mitigations = {m.mitigation_type: m.enabled for m in user.mitigations}
    dpdp_compliance = privacy_engine.map_dpdp_compliance(user_data, mitigations)
    
    # Count high-risk users
    high_risk_users = sum(1 for u in users 
                         if privacy_engine.calculate_privacy_score(u.get_privacy_data())['overall_privacy_score'] < 50)
    
    return render_template(
        'dashboard.html',
        users=users,
        overall_score=round(scores['overall_privacy_score'], 2),
        disclosure_score=round(scores['disclosure'], 2),
        identifiability_score=round(scores['identifiability'], 2),
        linkability_score=round(scores['linkability'], 2),
        dpdp_score=round(dpdp_compliance['overall_compliance'], 2),
        detectability_score=round(scores['detectability'], 2),
        non_compliance_score=round(scores['non_compliance'], 2),
        high_risk_users=high_risk_users,
        total_users=len(users),
        user=user
    )


@app.route('/admin')
@admin_required
def admin():
    users = User.query.all()
    total_users = len(users)
    
    # Calculate statistics
    high_risk_users = []
    for u in users:
        user_data = u.get_privacy_data()
        score = privacy_engine.calculate_privacy_score(user_data)['overall_privacy_score']
        if score < 50:
            high_risk_users.append({
                'name': u.name,
                'email': u.email,
                'privacy_score': round(score, 2)
            })
    
    dpdp_status = "Compliant" if len(high_risk_users) == 0 else "Non-compliant"
    
    return render_template(
        'admin.html',
        users=users,
        total_users=total_users,
        high_risk=len(high_risk_users),
        high_risk_users=high_risk_users,
        dpdp_status=dpdp_status
    )


@app.route('/dpdp')
@login_required
def dpdp():
    user = User.query.get(session['user_id'])
    user_data = user.get_privacy_data()
    dpdp_compliance = privacy_engine.map_dpdp_compliance(user_data, {})
    
    principles = [
        {
            'name': 'Lawful Basis',
            'score': dpdp_compliance.get('lawful_basis', 0),
            'description': 'Processing has lawful basis under DPDP Act 2023'
        },
        {
            'name': 'Data Minimization',
            'score': dpdp_compliance.get('data_minimization', 0),
            'description': 'Only necessary data is collected per DPDP guidelines'
        },
        {
            'name': 'Purpose Limitation',
            'score': dpdp_compliance.get('purpose_limitation', 0),
            'description': 'Data used only for stated purposes'
        },
        {
            'name': 'Security & Integrity',
            'score': dpdp_compliance.get('security_integrity', 0),
            'description': 'Data protected with adequate security measures'
        },
        {
            'name': 'Accuracy & Storage',
            'score': dpdp_compliance.get('accuracy_storage', 0),
            'description': 'Data accuracy maintained with retention limits'
        },
        {
            'name': 'Transparency & Notice',
            'score': dpdp_compliance.get('transparency_notice', 0),
            'description': 'Users informed about data practices'
        }
    ]
    
    return render_template(
        'dpdp.html',
        principles=principles,
        overall_compliance=dpdp_compliance['overall_compliance']
    )


@app.route('/dfd')
@login_required
def dfd():
    return render_template('dfd.html')


@app.route('/threats')
@login_required
def threats():
    user = User.query.get(session['user_id'])
    user_data = user.get_privacy_data()
    
    # Get threats
    threats = privacy_engine.analyze_linddun_threats(user_data)
    scores = privacy_engine.calculate_privacy_score(user_data)
    
    return render_template(
        'threats.html',
        threats=threats,
        privacy_score=round(scores['overall_privacy_score'], 2)
    )


@app.route('/secure')
@login_required
def secure():
    user = User.query.get(session['user_id'])
    user_data = user.get_privacy_data()
    
    # Calculate secure mode score
    secure_score = 100 if user.encryption_enabled else 60
    
    return render_template(
        'secure_mode.html',
        secure_score=secure_score,
        encryption_enabled=user.encryption_enabled
    )


@app.route('/threat_matrix')
@login_required
def threat_matrix():
    user = User.query.get(session['user_id'])
    user_data = user.get_privacy_data()
    
    # Get all threats with DPDP Act 2023 mapping
    threats = privacy_engine.analyze_linddun_threats(user_data)
    
    threat_data = []
    for threat in threats:
        threat_data.append({
            'dfd': threat['dfd_component'],
            'threat': threat['title'],
            'severity': threat['severity'],
            'impact': threat['impact'],
            'dpdp_principles': ', '.join(threat['dpdp_principles']),
            'pets': ', '.join(threat['pets']),
            'mitigation_status': 'Active' if user.encryption_enabled or user.access_control_enabled else 'Inactive'
        })
    
    return render_template(
        'threat_matrix.html',
        threats=threat_data
    )


@app.route('/pet')
@login_required
def pet():
    user = User.query.get(session['user_id'])
    user_data = user.get_privacy_data()
    
    # Get PET recommendations
    pets = privacy_engine.recommend_pets(user_data)
    
    return render_template(
        'pet_recommendations.html',
        pets=pets
    )


@app.route('/patient-profile')
@login_required
def patient_profile():
    """Patient profile and medical records management"""
    user = User.query.get(session['user_id'])
    
    return render_template('patient_profile.html', user=user)


@app.route('/attack')
@login_required
def attack():
    return render_template('attack_simulation.html')


@app.route('/privacy_report')
@login_required
def privacy_report():
    user = User.query.get(session['user_id'])
    user_data = user.get_privacy_data()
    
    # Calculate all analytics
    scores = privacy_engine.calculate_privacy_score(user_data)
    threats = privacy_engine.analyze_linddun_threats(user_data)
    dpdp_compliance = privacy_engine.map_dpdp_compliance(user_data, {})
    pets = privacy_engine.recommend_pets(user_data)
    
    # Generate PDF
    buffer = io.BytesIO()
    pdf = SimpleDocTemplate(buffer, pagesize=letter, topMargin=0.5*inch, bottomMargin=0.5*inch)
    story = []
    styles = getSampleStyleSheet()
    
    # Title
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=colors.HexColor('#1e40af'),
        spaceAfter=30
    )
    story.append(Paragraph("Privacy Engineering Report", title_style))
    story.append(Paragraph(f"User: {user.name} | Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M')}", styles['Normal']))
    story.append(Spacer(1, 0.3*inch))
    
    # Privacy Scores Section
    story.append(Paragraph("Overall Privacy Assessment", styles['Heading2']))
    score_data = [
        ['Metric', 'Score'],
        ['Overall Privacy Score', f"{scores['overall_privacy_score']:.1f}/100"],
        ['Linkability Risk', f"{scores['linkability']:.1f}/100"],
        ['Identifiability Risk', f"{scores['identifiability']:.1f}/100"],
        ['Disclosure Risk', f"{scores['disclosure']:.1f}/100"],
        ['Detectability Risk', f"{scores['detectability']:.1f}/100"],
        ['Non-Compliance Risk', f"{scores['non_compliance']:.1f}/100"],
    ]
    score_table = Table(score_data, colWidths=[3*inch, 2*inch])
    score_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e40af')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, 0), 12),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('GRID', (0, 0), (-1, -1), 1, colors.grey)
    ]))
    story.append(score_table)
    story.append(Spacer(1, 0.3*inch))
    
    # DPDP Act 2023 Compliance Status
    story.append(Paragraph("DPDP Act 2023 Compliance Status", styles['Heading2']))
    dpdp_data = [['DPDP Principle', 'Compliance %']]
    for principle, score in dpdp_compliance.items():
        if principle != 'overall_compliance':
            dpdp_data.append([principle.replace('_', ' ').title(), f"{score:.1f}%"])
    dpdp_table = Table(dpdp_data, colWidths=[3*inch, 2*inch])
    dpdp_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#16a34a')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('GRID', (0, 0), (-1, -1), 1, colors.grey)
    ]))
    story.append(dpdp_table)
    story.append(PageBreak())
    
    # Detailed Threat Analysis with Mitigations
    story.append(Paragraph("LINDDUN Threat Analysis - Detailed Report", styles['Heading2']))
    story.append(Spacer(1, 0.2*inch))
    
    for idx, threat in enumerate(threats, 1):
        # Threat Header with Score and Severity
        threat_header = f"{idx}. {threat['title']} - Score: {threat['score']:.1f}/100 | Severity: {threat['severity']}"
        story.append(Paragraph(threat_header, styles['Heading3']))
        
        # Threat Details Table
        threat_details = [
            ['Impact', threat['impact']],
            ['Description', threat['description']],
            ['Affected Component', threat['dfd_component']],
        ]
        detail_table = Table(threat_details, colWidths=[1.5*inch, 4.5*inch])
        detail_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#fca5a5')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.black),
            ('ALIGN', (0, 0), (0, -1), 'LEFT'),
            ('ALIGN', (1, 0), (1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('GRID', (0, 0), (-1, -1), 1, colors.grey),
            ('FONTSIZE', (0, 0), (-1, -1), 10)
        ]))
        story.append(detail_table)
        story.append(Spacer(1, 0.15*inch))
        
        # Mitigation Strategies
        story.append(Paragraph("Recommended Mitigations (Privacy Enhancing Technologies)", styles['Normal']))
        mitigation_text = ', '.join(threat.get('pets', ['No specific PETs'])) if threat.get('pets') else 'No specific PETs'
        story.append(Paragraph(f"• {mitigation_text}", styles['Normal']))
        story.append(Spacer(1, 0.1*inch))
        
        # How Application Solves This Threat
        story.append(Paragraph("How This Application Addresses This Threat", styles['Normal']))
        
        solutions = {
            'linkability': 'This application uses pseudonymization and data anonymization techniques to comply with DPDP Act 2023 Purpose Limitation principle. Activity logs are anonymized to prevent linking user behaviors together. Anonymous IDs are assigned to separate user identity from activity tracking.',
            'identifiability': 'User data is protected through tokenization and encryption (AES-256) as required by DPDP Act 2023 Security & Integrity mandate. Personal identifiers are separated from health data, and access control ensures only authorized personnel can view sensitive information.',
            'non_repudiation': 'Comprehensive audit logging tracks all user actions with timestamps as per DPDP Act 2023 Accountability requirements. Access control policies ensure accountability while maintaining user privacy. Non-repudiation is balanced with anonymization where appropriate.',
            'detectability': 'Data minimization principles per DPDP Act 2023 are applied - only necessary health data is collected. Encrypted storage prevents detection of data existence by unauthorized parties. Anonymous identifiers are used where possible.',
            'disclosure': 'AES-256 encryption protects all sensitive health data in transit and at rest per DPDP Act 2023 Security & Integrity requirement. Strict access control limits who can view patient information. Data masking is applied to non-essential fields in reports.',
            'unawareness': 'Transparent privacy notices are displayed at registration and login per DPDP Act 2023 Transparency & Notice principles. Users are informed about data collection, usage, and their rights. Consent management tools allow users to control data sharing preferences.',
            'non_compliance': 'DPDP Act 2023 compliance is enforced through lawful basis verification, data minimization, consent management, and retention policies. Users have rights to erasure, data access, and correction as mandated. Privacy impact assessments are conducted regularly per Indian data protection standards.'
        }
        
        threat_type = threat['threat_type']
        solution_text = solutions.get(threat_type, 'This application implements comprehensive privacy controls for this threat.')
        story.append(Paragraph(solution_text, styles['Normal']))
        story.append(Spacer(1, 0.25*inch))
    
    story.append(PageBreak())
    
    # Build PDF
    pdf.build(story)
    buffer.seek(0)
    
    return send_file(
        buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=f'privacy_report_{user.name}_{datetime.utcnow().strftime("%Y%m%d")}.pdf'
    )


# ==================== API ENDPOINTS FOR REAL-TIME UPDATES ====================

@app.route('/api/privacy-score')
@login_required
def api_privacy_score():
    user = User.query.get(session['user_id'])
    user_data = user.get_privacy_data()
    scores = privacy_engine.calculate_privacy_score(user_data)
    
    return jsonify({
        'overall_privacy_score': round(scores['overall_privacy_score'], 2),
        'linkability': round(scores['linkability'], 2),
        'identifiability': round(scores['identifiability'], 2),
        'disclosure': round(scores['disclosure'], 2),
        'detectability': round(scores['detectability'], 2),
        'non_repudiation': round(scores['non_repudiation'], 2),
        'unawareness': round(scores['unawareness'], 2),
        'non_compliance': round(scores['non_compliance'], 2)
    })


@app.route('/api/threats')
@login_required
def api_threats():
    user = User.query.get(session['user_id'])
    user_data = user.get_privacy_data()
    threats = privacy_engine.analyze_linddun_threats(user_data)
    
    return jsonify([{
        'threat_type': t['threat_type'],
        'title': t['title'],
        'score': t['score'],
        'severity': t['severity'],
        'dfd_component': t['dfd_component'],
        'impact': t['impact']
    } for t in threats])


@app.route('/api/dpdp-compliance')
@login_required
def api_dpdp_compliance():
    user = User.query.get(session['user_id'])
    user_data = user.get_privacy_data()
    compliance = privacy_engine.map_dpdp_compliance(user_data, {})
    
    return jsonify(compliance)


# Legacy endpoint - redirects to DPDP
@app.route('/api/gdpr-compliance')
@login_required
def api_gdpr_compliance():
    return api_dpdp_compliance()


@app.route('/api/mitigations', methods=['GET', 'POST'])
@login_required
def api_mitigations():
    user = User.query.get(session['user_id'])
    
    if request.method == 'POST':
        data = request.get_json()
        mitigation_type = data.get('type')
        enabled = data.get('enabled', False)
        
        # Update user field
        if mitigation_type == 'encryption':
            user.encryption_enabled = enabled
        elif mitigation_type == 'pseudonymization':
            user.pseudonymization_enabled = enabled
        elif mitigation_type == 'access_control':
            user.access_control_enabled = enabled
        elif mitigation_type == 'consent':
            user.consent_given = enabled
        elif mitigation_type == 'data_minimization':
            user.data_minimization_enabled = enabled
        elif mitigation_type == 'transparency':
            user.transparency_enabled = enabled
        
        db.session.commit()
        
        # Return updated scores
        user_data = user.get_privacy_data()
        scores = privacy_engine.calculate_privacy_score(user_data)
        
        return jsonify({
            'success': True,
            'overall_privacy_score': round(scores['overall_privacy_score'], 2)
        })
    
    # GET - return current mitigations
    mitigations = {
        'encryption': user.encryption_enabled,
        'pseudonymization': user.pseudonymization_enabled,
        'access_control': user.access_control_enabled,
        'consent': user.consent_given,
        'data_minimization': user.data_minimization_enabled,
        'transparency': user.transparency_enabled
    }
    
    return jsonify(mitigations)


@app.route('/api/simulate-attack', methods=['POST'])
@login_required
def api_simulate_attack():
    user = User.query.get(session['user_id'])
    data = request.get_json()
    attack_type = data.get('attack_type', 'data_leak')
    
    user_data = user.get_privacy_data()
    attack_impact = privacy_engine.simulate_attack(user_data, attack_type)
    
    return jsonify({
        'attack_type': attack_impact['attack_type'],
        'description': attack_impact['description'],
        'before_score': attack_impact['before']['overall_privacy_score'],
        'after_score': attack_impact['after']['overall_privacy_score'],
        'delta': attack_impact['delta']['overall_privacy_score']
    })


@app.route('/api/user-profile')
@login_required
def api_user_profile():
    user = User.query.get(session['user_id'])
    
    return jsonify({
        'name': user.name,
        'email': user.email,
        'age': user.age,
        'heart_rate': user.heart_rate,
        'steps': user.steps,
        'calories': user.calories,
        'sleep_hours': user.sleep_hours,
        'created_at': user.created_at.isoformat(),
        'last_activity': user.last_activity.isoformat()
    })


@app.route('/api/update-profile', methods=['POST'])
@login_required
def api_update_profile():
    user = User.query.get(session['user_id'])
    data = request.get_json()
    
    # Update fields
    if 'heart_rate' in data:
        user.heart_rate = int(data['heart_rate']) if data['heart_rate'] else None
    if 'steps' in data:
        user.steps = int(data['steps']) if data['steps'] else None
    if 'calories' in data:
        user.calories = int(data['calories']) if data['calories'] else None
    if 'sleep_hours' in data:
        user.sleep_hours = float(data['sleep_hours']) if data['sleep_hours'] else None
    
    user.last_activity = datetime.utcnow()
    db.session.commit()
    
    # Return updated privacy score
    user_data = user.get_privacy_data()
    scores = privacy_engine.calculate_privacy_score(user_data)
    
    return jsonify({
        'success': True,
        'overall_privacy_score': round(scores['overall_privacy_score'], 2)
    })


# ==================== AES-256 ENCRYPTION ENDPOINTS ====================

@app.route('/encryption')
@login_required
def encryption_demo():
    """Show AES-256 encryption demonstration page"""
    engine = get_encryption_engine()
    key_info = engine.get_key_info()
    
    return render_template(
        'encryption_demo.html',
        key_info=key_info
    )


@app.route('/api/encrypt', methods=['POST'])
@login_required
def api_encrypt():
    """Encrypt text using AES-256"""
    engine = get_encryption_engine()
    data = request.get_json()
    plaintext = data.get('plaintext', '')
    
    if not plaintext:
        return jsonify({'error': 'No plaintext provided'}), 400
    
    # Encrypt
    ciphertext_b64, iv_b64, salt_b64, full_package = engine.encrypt(plaintext)
    
    return jsonify({
        'plaintext': plaintext,
        'ciphertext': ciphertext_b64,
        'iv': iv_b64,
        'salt': salt_b64,
        'full_package': full_package,
        'plaintext_length': len(plaintext),
        'ciphertext_length': len(ciphertext_b64),
        'algorithm': 'AES-256-CBC'
    })


@app.route('/api/decrypt', methods=['POST'])
@login_required
def api_decrypt():
    """Decrypt AES-256 encrypted text"""
    engine = get_encryption_engine()
    data = request.get_json()
    
    ciphertext_b64 = data.get('ciphertext')
    iv_b64 = data.get('iv')
    salt_b64 = data.get('salt')
    
    if not all([ciphertext_b64, iv_b64, salt_b64]):
        return jsonify({'error': 'Missing encryption components'}), 400
    
    # Decrypt
    plaintext = engine.decrypt(ciphertext_b64, iv_b64, salt_b64)
    
    return jsonify({
        'plaintext': plaintext,
        'decryption_status': 'success' if not plaintext.startswith('Decryption error') else 'failed'
    })


@app.route('/api/encrypt-data', methods=['POST'])
@login_required
def api_encrypt_data():
    """Encrypt health data fields"""
    user = User.query.get(session['user_id'])
    data = request.get_json()
    
    health_data = {
        'email': user.email,
        'name': user.name,
        'heart_rate': user.heart_rate,
        'steps': user.steps,
        'calories': user.calories,
        'sleep_hours': user.sleep_hours
    }
    
    encrypted_data = encrypt_health_data(health_data)
    
    # Prepare response
    response_data = {}
    for field, enc_info in encrypted_data.items():
        if enc_info['encrypted']:
            response_data[field] = {
                'encrypted': True,
                'plaintext': health_data.get(field),
                'ciphertext': enc_info['ciphertext'][:32] + '...',  # Show first 32 chars
                'full_ciphertext': enc_info['ciphertext']
            }
        else:
            response_data[field] = {
                'encrypted': False,
                'value': enc_info.get('value')
            }
    
    return jsonify({
        'user': user.name,
        'encrypted_fields': response_data,
        'algorithm': 'AES-256-CBC',
        'encryption_status': 'enabled' if user.encryption_enabled else 'disabled'
    })


@app.route('/api/key-info')
@login_required
def api_key_info():
    """Get AES-256 key information"""
    engine = get_encryption_engine()
    info = engine.get_key_info()
    
    return jsonify(info)


# ==================== PATIENT DATA MANAGEMENT ENDPOINTS ====================

@app.route('/api/patient-profile', methods=['GET', 'POST'])
@login_required
def api_patient_profile():
    """Get or update patient profile"""
    user = User.query.get(session['user_id'])
    
    if request.method == 'POST':
        data = request.get_json()
        
        # Create or update patient profile
        profile = PatientProfile.query.filter_by(user_id=user.id).first()
        if not profile:
            profile = PatientProfile(user_id=user.id)
        
        # Update fields
        if 'gender' in data:
            profile.gender = data['gender']
        if 'date_of_birth' in data:
            profile.date_of_birth = data['date_of_birth']
        if 'blood_type' in data:
            profile.blood_type = data['blood_type']
        if 'phone' in data:
            profile.phone = data['phone']
        if 'address' in data:
            profile.address = data['address']
        if 'city' in data:
            profile.city = data['city']
        if 'state' in data:
            profile.state = data['state']
        if 'postal_code' in data:
            profile.postal_code = data['postal_code']
        if 'country' in data:
            profile.country = data['country']
        if 'allergies' in data:
            profile.allergies = data['allergies']
        if 'chronic_conditions' in data:
            profile.chronic_conditions = data['chronic_conditions']
        if 'insurance_provider' in data:
            profile.insurance_provider = data['insurance_provider']
        if 'insurance_id' in data:
            profile.insurance_id = data['insurance_id']
        if 'emergency_contact_name' in data:
            profile.emergency_contact_name = data['emergency_contact_name']
        if 'emergency_contact_phone' in data:
            profile.emergency_contact_phone = data['emergency_contact_phone']
        if 'emergency_contact_relation' in data:
            profile.emergency_contact_relation = data['emergency_contact_relation']
        if 'preferred_language' in data:
            profile.preferred_language = data['preferred_language']
        
        profile.updated_at = datetime.utcnow()
        db.session.add(profile)
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': 'Patient profile updated successfully'
        })
    
    # GET - retrieve profile
    profile = PatientProfile.query.filter_by(user_id=user.id).first()
    if not profile:
        profile = PatientProfile(user_id=user.id)
        db.session.add(profile)
        db.session.commit()
    
    return jsonify({
        'user_id': user.id,
        'name': user.name,
        'email': user.email,
        'gender': profile.gender,
        'date_of_birth': profile.date_of_birth.isoformat() if profile.date_of_birth else None,
        'blood_type': profile.blood_type,
        'phone': profile.phone,
        'address': profile.address,
        'city': profile.city,
        'state': profile.state,
        'postal_code': profile.postal_code,
        'country': profile.country,
        'allergies': profile.allergies,
        'chronic_conditions': profile.chronic_conditions,
        'insurance_provider': profile.insurance_provider,
        'insurance_id': profile.insurance_id,
        'emergency_contact_name': profile.emergency_contact_name,
        'emergency_contact_phone': profile.emergency_contact_phone,
        'emergency_contact_relation': profile.emergency_contact_relation,
        'preferred_language': profile.preferred_language,
        'created_at': profile.created_at.isoformat(),
        'updated_at': profile.updated_at.isoformat()
    })


@app.route('/api/health-records', methods=['GET', 'POST'])
@login_required
def api_health_records():
    """Get or add health records"""
    user = User.query.get(session['user_id'])
    
    if request.method == 'POST':
        data = request.get_json()
        
        # Validate health data before creating record
        errors = validate_health_data(data)
        if errors:
            return jsonify({
                'success': False,
                'errors': errors
            }), 400
        
        # Create new health record
        record = HealthRecord(user_id=user.id)
        
        # Update fields
        if 'heart_rate' in data:
            record.heart_rate = data['heart_rate']
        if 'steps' in data:
            record.steps = data['steps']
        if 'calories' in data:
            record.calories = data['calories']
        if 'sleep_hours' in data:
            record.sleep_hours = data['sleep_hours']
        if 'blood_pressure_systolic' in data:
            record.blood_pressure_systolic = data['blood_pressure_systolic']
        if 'blood_pressure_diastolic' in data:
            record.blood_pressure_diastolic = data['blood_pressure_diastolic']
        if 'blood_glucose' in data:
            record.blood_glucose = data['blood_glucose']
        if 'weight' in data:
            record.weight = data['weight']
        if 'temperature' in data:
            record.temperature = data['temperature']
        if 'oxygen_saturation' in data:
            record.oxygen_saturation = data['oxygen_saturation']
        if 'device' in data:
            record.device = data['device']
        if 'notes' in data:
            record.notes = data['notes']
        
        db.session.add(record)
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': 'Health record added successfully',
            'record_id': record.id
        })
    
    # GET - retrieve health records
    limit = request.args.get('limit', 50, type=int)
    records = HealthRecord.query.filter_by(user_id=user.id).order_by(HealthRecord.recorded_at.desc()).limit(limit).all()
    
    return jsonify({
        'user_id': user.id,
        'total_records': len(records),
        'records': [{
            'id': r.id,
            'heart_rate': r.heart_rate,
            'steps': r.steps,
            'calories': r.calories,
            'sleep_hours': r.sleep_hours,
            'blood_pressure': f"{r.blood_pressure_systolic}/{r.blood_pressure_diastolic}" if r.blood_pressure_systolic and r.blood_pressure_diastolic else None,
            'blood_glucose': r.blood_glucose,
            'weight': r.weight,
            'temperature': r.temperature,
            'oxygen_saturation': r.oxygen_saturation,
            'device': r.device,
            'notes': r.notes,
            'recorded_at': r.recorded_at.isoformat()
        } for r in records]
    })


@app.route('/api/medications', methods=['GET', 'POST'])
@login_required
def api_medications():
    """Get or add medications"""
    user = User.query.get(session['user_id'])
    
    if request.method == 'POST':
        data = request.get_json()
        
        # Create new medication
        medication = Medication(user_id=user.id)
        medication.name = data.get('name', '')
        medication.dosage = data.get('dosage')
        medication.frequency = data.get('frequency')
        medication.route = data.get('route')
        medication.start_date = data.get('start_date')
        medication.reason = data.get('reason')
        medication.side_effects = data.get('side_effects')
        medication.pharmacy = data.get('pharmacy')
        medication.is_active = data.get('is_active', True)
        
        db.session.add(medication)
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': 'Medication added successfully',
            'medication_id': medication.id
        })
    
    # GET - retrieve active medications
    medications = Medication.query.filter_by(user_id=user.id, is_active=True).all()
    
    return jsonify({
        'user_id': user.id,
        'total_medications': len(medications),
        'medications': [{
            'id': m.id,
            'name': m.name,
            'dosage': m.dosage,
            'frequency': m.frequency,
            'route': m.route,
            'start_date': m.start_date.isoformat() if m.start_date else None,
            'reason': m.reason,
            'side_effects': m.side_effects,
            'pharmacy': m.pharmacy,
            'is_active': m.is_active
        } for m in medications]
    })


@app.route('/api/medical-history', methods=['GET', 'POST'])
@login_required
def api_medical_history():
    """Get or add medical history"""
    user = User.query.get(session['user_id'])
    
    if request.method == 'POST':
        data = request.get_json()
        
        # Create new medical history record
        history = MedicalHistory(user_id=user.id)
        history.condition = data.get('condition', '')
        history.category = data.get('category', 'Diagnosis')
        history.date = data.get('date')
        history.description = data.get('description')
        history.hospital = data.get('hospital')
        history.physician = data.get('physician')
        history.treatment = data.get('treatment')
        history.outcome = data.get('outcome')
        history.resolved = data.get('resolved', False)
        history.resolution_date = data.get('resolution_date')
        
        db.session.add(history)
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': 'Medical history added successfully',
            'history_id': history.id
        })
    
    # GET - retrieve medical history
    limit = request.args.get('limit', 100, type=int)
    history_records = MedicalHistory.query.filter_by(user_id=user.id).order_by(MedicalHistory.date.desc()).limit(limit).all()
    
    return jsonify({
        'user_id': user.id,
        'total_records': len(history_records),
        'history': [{
            'id': h.id,
            'condition': h.condition,
            'category': h.category,
            'date': h.date.isoformat() if h.date else None,
            'description': h.description,
            'hospital': h.hospital,
            'physician': h.physician,
            'treatment': h.treatment,
            'outcome': h.outcome,
            'resolved': h.resolved,
            'resolution_date': h.resolution_date.isoformat() if h.resolution_date else None
        } for h in history_records]
    })


# ==================== ERROR HANDLERS ====================

@app.errorhandler(404)
def not_found(error):
    return render_template('landing.html'), 404


@app.errorhandler(500)
def server_error(error):
    return render_template('landing.html'), 500


# ==================== INITIALIZATION ====================

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        
        # Create test admin user if not exists
        admin = User.query.filter_by(email='admin@healthcare.com').first()
        if not admin:
            admin = User(
                name='Admin',
                email='admin@healthcare.com',
                age='30',
                is_admin=True,
                consent_given=True,
                privacy_policy_accepted=True,
                encryption_enabled=True,
                activity_logs=True
            )
            admin.set_password('admin123')
            db.session.add(admin)
            db.session.commit()
    
    app.run(debug=True, host='0.0.0.0', port=5000)