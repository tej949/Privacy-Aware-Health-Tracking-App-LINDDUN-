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
    
    # Get GDPR compliance
    mitigations = {m.mitigation_type: m.enabled for m in user.mitigations}
    gdpr_compliance = privacy_engine.map_gdpr_compliance(user_data, mitigations)
    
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
        gdpr_score=round(gdpr_compliance['overall_compliance'], 2),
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
    
    gdpr_status = "Compliant" if len(high_risk_users) == 0 else "Non-compliant"
    
    return render_template(
        'admin.html',
        users=users,
        total_users=total_users,
        high_risk=len(high_risk_users),
        high_risk_users=high_risk_users,
        gdpr_status=gdpr_status
    )


@app.route('/gdpr')
@login_required
def gdpr():
    user = User.query.get(session['user_id'])
    user_data = user.get_privacy_data()
    gdpr_compliance = privacy_engine.map_gdpr_compliance(user_data, {})
    
    principles = [
        {
            'name': 'Transparency',
            'score': gdpr_compliance.get('transparency', 0),
            'description': 'Users are informed about data practices'
        },
        {
            'name': 'Data Minimization',
            'score': gdpr_compliance.get('data_minimization', 0),
            'description': 'Only necessary data is collected'
        },
        {
            'name': 'Purpose Limitation',
            'score': gdpr_compliance.get('purpose_limitation', 0),
            'description': 'Data used only for stated purposes'
        },
        {
            'name': 'Confidentiality',
            'score': gdpr_compliance.get('confidentiality', 0),
            'description': 'Data is protected from unauthorized access'
        },
        {
            'name': 'User Consent',
            'score': gdpr_compliance.get('user_consent', 0),
            'description': 'Users have given explicit consent'
        },
        {
            'name': 'Accountability',
            'score': gdpr_compliance.get('accountability', 0),
            'description': 'Organization can demonstrate compliance'
        }
    ]
    
    return render_template(
        'gdpr.html',
        principles=principles,
        overall_compliance=gdpr_compliance['overall_compliance']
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
    
    # Get all threats with GDPR mapping
    threats = privacy_engine.analyze_linddun_threats(user_data)
    
    threat_data = []
    for threat in threats:
        threat_data.append({
            'dfd': threat['dfd_component'],
            'threat': threat['title'],
            'severity': threat['severity'],
            'impact': threat['impact'],
            'gdpr_principles': ', '.join(threat['gdpr_principles']),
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
    gdpr_compliance = privacy_engine.map_gdpr_compliance(user_data, {})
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
    
    # GDPR Compliance
    story.append(Paragraph("GDPR Compliance Status", styles['Heading2']))
    gdpr_data = [['Principle', 'Compliance %']]
    for principle, score in gdpr_compliance.items():
        if principle != 'overall_compliance':
            gdpr_data.append([principle.title(), f"{score:.1f}%"])
    gdpr_table = Table(gdpr_data, colWidths=[3*inch, 2*inch])
    gdpr_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#16a34a')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('GRID', (0, 0), (-1, -1), 1, colors.grey)
    ]))
    story.append(gdpr_table)
    story.append(PageBreak())
    
    # Identified Threats
    story.append(Paragraph("LINDDUN Threats Identified", styles['Heading2']))
    threat_data = [['Threat', 'Severity', 'Impact']]
    for threat in threats[:10]:
        threat_data.append([
            threat['title'],
            threat['severity'],
            threat['impact'][:50] + '...' if len(threat['impact']) > 50 else threat['impact']
        ])
    threat_table = Table(threat_data, colWidths=[2*inch, 1.5*inch, 2*inch])
    threat_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#dc2626')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('GRID', (0, 0), (-1, -1), 1, colors.grey)
    ]))
    story.append(threat_table)
    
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


@app.route('/api/gdpr-compliance')
@login_required
def api_gdpr_compliance():
    user = User.query.get(session['user_id'])
    user_data = user.get_privacy_data()
    compliance = privacy_engine.map_gdpr_compliance(user_data, {})
    
    return jsonify(compliance)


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