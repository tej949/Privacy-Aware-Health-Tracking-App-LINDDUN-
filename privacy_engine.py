"""
LINDDUN Privacy Threat Modeling Engine
Real-time privacy analysis for healthcare data
"""
import hashlib
import json
from datetime import datetime, timedelta
from typing import Dict, List, Tuple


class PrivacyEngine:
    """Main privacy analysis engine for LINDDUN threat modeling"""
    
    def __init__(self):
        self.threat_weights = {
            'linkability': 0.15,
            'identifiability': 0.20,
            'non_repudiation': 0.10,
            'detectability': 0.12,
            'disclosure': 0.25,
            'unawareness': 0.10,
            'non_compliance': 0.08
        }
        
        self.dpdp_principles = {
            'lawful_basis': 0.15,
            'purpose_limitation': 0.15,
            'data_minimization': 0.20,
            'accuracy_storage': 0.12,
            'security_integrity': 0.25,
            'transparency_notice': 0.13
        }
    
    def calculate_privacy_score(self, user_data: Dict) -> Dict:
        """
        Calculate comprehensive privacy score from user data.
        Returns overall score and individual LINDDUN threat scores.
        """
        scores = {
            'linkability': self._calculate_linkability(user_data),
            'identifiability': self._calculate_identifiability(user_data),
            'non_repudiation': self._calculate_non_repudiation(user_data),
            'detectability': self._calculate_detectability(user_data),
            'disclosure': self._calculate_disclosure(user_data),
            'unawareness': self._calculate_unawareness(user_data),
            'non_compliance': self._calculate_non_compliance(user_data)
        }
        
        # Calculate weighted overall score (invert threats to privacy score)
        threat_score = sum(
            scores[threat] * self.threat_weights[threat]
            for threat in scores
        )
        
        overall_privacy_score = 100 - threat_score
        scores['overall_privacy_score'] = max(0, min(100, overall_privacy_score))
        
        return scores
    
    def _calculate_linkability(self, user_data: Dict) -> float:
        """
        LINKABILITY: Can activities be linked to the same user?
        High risk if: activity logs exist, behavioral data tracked, timestamps preserved
        """
        risk = 0
        
        # Check if activity logs exist
        if user_data.get('activity_logs'):
            risk += 30
        
        # Check if timestamps preserved
        if user_data.get('created_at') and user_data.get('last_activity'):
            risk += 20
        
        # Check if multiple data points collected
        health_fields = ['heart_rate', 'steps', 'calories', 'sleep_hours']
        collected_fields = sum(1 for field in health_fields if user_data.get(field))
        if collected_fields >= 3:
            risk += 25
        
        # Mitigations
        if user_data.get('pseudonymization_enabled'):
            risk -= 40
        if user_data.get('anonymized_id'):
            risk -= 30
        
        return max(0, min(100, risk))
    
    def _calculate_identifiability(self, user_data: Dict) -> float:
        """
        IDENTIFIABILITY: Can data be linked to a specific person?
        High risk if: email stored, name stored, or both together
        """
        risk = 0
        
        # Email is a strong identifier
        if user_data.get('email'):
            risk += 40
        
        # Name is a strong identifier
        if user_data.get('name'):
            risk += 30
        
        # Age could be identifying in combination
        if user_data.get('age') and (user_data.get('email') or user_data.get('name')):
            risk += 15
        
        # Email + health data = high identifiability
        health_fields = ['heart_rate', 'steps', 'calories', 'sleep_hours']
        if user_data.get('email') and any(user_data.get(f) for f in health_fields):
            risk += 20
        
        # Mitigations
        if user_data.get('tokenization_enabled'):
            risk -= 35
        if user_data.get('anonymized_id'):
            risk -= 45
        if user_data.get('encryption_enabled'):
            risk -= 20
        
        return max(0, min(100, risk))
    
    def _calculate_non_repudiation(self, user_data: Dict) -> float:
        """
        NON-REPUDIATION: Can actions be attributed to a user?
        Risk if: logs exist, audit trails, timestamps
        """
        risk = 0
        
        # Activity logs enable non-repudiation
        if user_data.get('activity_logs'):
            risk += 35
        
        # Admin access logs
        if user_data.get('admin_logs'):
            risk += 30
        
        # Timestamps
        if user_data.get('last_activity'):
            risk += 15
        
        # Mitigations
        if user_data.get('anonymized_id'):
            risk -= 40
        if user_data.get('access_control_enabled'):
            risk -= 25
        
        return max(0, min(100, risk))
    
    def _calculate_detectability(self, user_data: Dict) -> float:
        """
        DETECTABILITY: Can existence of data be detected?
        Risk if: records identifiable, patterns detectable
        """
        risk = 0
        
        # Identifiable records
        if user_data.get('email') or user_data.get('name'):
            risk += 35
        
        # Health data existence could be detected
        health_fields = ['heart_rate', 'steps', 'calories', 'sleep_hours']
        if any(user_data.get(f) for f in health_fields):
            risk += 20
        
        # If publicly linked to healthcare
        if user_data.get('linked_to_healthcare_provider'):
            risk += 25
        
        # Mitigations
        if user_data.get('anonymized_id'):
            risk -= 50
        if user_data.get('data_minimization_enabled'):
            risk -= 30
        
        return max(0, min(100, risk))
    
    def _calculate_disclosure(self, user_data: Dict) -> float:
        """
        DISCLOSURE: Can information be disclosed to unauthorized parties?
        Risk if: passwords plain text, unencrypted storage, no access control
        """
        risk = 0
        
        # Plain text password is critical risk
        if user_data.get('password') and not user_data.get('password_hashed'):
            risk += 50
        
        # Unencrypted health data
        if (user_data.get('heart_rate') or user_data.get('steps')) and not user_data.get('encryption_enabled'):
            risk += 35
        
        # No access control
        if not user_data.get('access_control_enabled'):
            risk += 25
        
        # Admin can see all data
        if user_data.get('admin_unrestricted_access'):
            risk += 20
        
        # Mitigations
        if user_data.get('encryption_enabled'):
            risk -= 40
        if user_data.get('access_control_enabled'):
            risk -= 30
        if user_data.get('password_hashed'):
            risk -= 35
        
        return max(0, min(100, risk))
    
    def _calculate_unawareness(self, user_data: Dict) -> float:
        """
        UNAWARENESS: Is the user unaware their data is being collected/used?
        Risk if: no consent, no privacy policy, hidden tracking
        """
        risk = 0
        
        # No explicit consent
        if not user_data.get('consent_given'):
            risk += 50
        
        # No privacy notification
        if not user_data.get('privacy_notified'):
            risk += 30
        
        # Hidden analytics
        if user_data.get('activity_logs') and not user_data.get('user_aware_of_tracking'):
            risk += 25
        
        # Mitigations
        if user_data.get('consent_given'):
            risk -= 50
        if user_data.get('privacy_policy_accepted'):
            risk -= 30
        if user_data.get('transparency_enabled'):
            risk -= 20
        
        return max(0, min(100, risk))
    
    def _calculate_non_compliance(self, user_data: Dict) -> float:
        """
        NON-COMPLIANCE: Non-compliance with DPDP Act 2023 (India's Digital Personal Data Protection Act)
        Risk if: missing consent, no data minimization, excessive retention, no security measures
        """
        risk = 0
        
        # Missing consent (violation of DPDP Act lawful basis requirement)
        if not user_data.get('consent_given'):
            risk += 40
        
        # Excessive data collection (violation of data minimization)
        health_fields = ['heart_rate', 'steps', 'calories', 'sleep_hours']
        if sum(1 for f in health_fields if user_data.get(f)) > 3:
            risk += 20
        
        # No data retention policy (violation of storage limitation)
        if not user_data.get('data_retention_period'):
            risk += 25
        
        # No right to erasure mechanism (violation of individual rights under DPDP Act)
        if not user_data.get('right_to_erasure_enabled'):
            risk += 20
        
        # Admin has unrestricted access (violates accountability requirement)
        if user_data.get('admin_unrestricted_access'):
            risk += 15
        
        # Mitigations
        if user_data.get('consent_given'):
            risk -= 40
        if user_data.get('data_minimization_enabled'):
            risk -= 25
        if user_data.get('right_to_erasure_enabled'):
            risk -= 20
        
        return max(0, min(100, risk))
    
    def analyze_linddun_threats(self, user_data: Dict) -> List[Dict]:
        """
        Generate list of LINDDUN threats with severity levels
        """
        threats = []
        scores = self.calculate_privacy_score(user_data)
        
        threat_info = {
            'linkability': {
                'title': 'Linkability',
                'description': 'Activities can be linked to the same user',
                'dfd_component': 'Analytics Engine',
                'impact': 'Behavior profiling and user pattern tracking'
            },
            'identifiability': {
                'title': 'Identifiability',
                'description': 'Data can be linked to a specific person',
                'dfd_component': 'Health Database',
                'impact': 'User identity exposure'
            },
            'non_repudiation': {
                'title': 'Non-Repudiation',
                'description': 'Actions cannot be denied',
                'dfd_component': 'Admin Dashboard',
                'impact': 'User accountability without consent'
            },
            'detectability': {
                'title': 'Detectability',
                'description': 'Existence of data can be detected',
                'dfd_component': 'User Profile',
                'impact': 'User presence detection'
            },
            'disclosure': {
                'title': 'Disclosure',
                'description': 'Information can be disclosed to unauthorized parties',
                'dfd_component': 'Authentication System',
                'impact': 'Unauthorized data leakage'
            },
            'unawareness': {
                'title': 'Unawareness',
                'description': 'User unaware of data collection/usage',
                'dfd_component': 'Health Tracking System',
                'impact': 'Privacy violation without user knowledge'
            },
            'non_compliance': {
                'title': 'Non-Compliance',
                'description': 'Non-compliance with DPDP Act 2023 (India)/privacy regulations',
                'dfd_component': 'Health Database',
                'impact': 'Legal and regulatory violations'
            }
        }
        
        for threat_type, score in scores.items():
            if threat_type == 'overall_privacy_score':
                continue
            
            info = threat_info.get(threat_type, {})
            severity = self._score_to_severity(score)
            
            threats.append({
                'threat_type': threat_type,
                'title': info.get('title', threat_type.title()),
                'description': info.get('description', ''),
                'score': round(score, 2),
                'severity': severity,
                'dfd_component': info.get('dfd_component', ''),
                'impact': info.get('impact', ''),
                'pets': self._recommend_pets_for_threat(threat_type),
                'dpdp_principles': self._get_related_dpdp_principles(threat_type)
            })
        
        return sorted(threats, key=lambda x: x['score'], reverse=True)
    
    def _score_to_severity(self, score: float) -> str:
        """Convert score to severity level"""
        if score >= 75:
            return "Critical"
        elif score >= 50:
            return "High"
        elif score >= 25:
            return "Medium"
        else:
            return "Low"
    
    def _recommend_pets_for_threat(self, threat_type: str) -> List[str]:
        """Recommend Privacy Enhancing Technologies for specific threat"""
        pet_map = {
            'linkability': ['Pseudonymization', 'Anonymous IDs', 'Data Anonymization'],
            'identifiability': ['Tokenization', 'Pseudonymization', 'Encryption'],
            'non_repudiation': ['Access Control', 'Anonymization', 'Audit Logs'],
            'detectability': ['Anonymization', 'Data Minimization', 'Encryption'],
            'disclosure': ['Encryption (AES-256)', 'Access Control', 'Data Masking'],
            'unawareness': ['Transparency Tools', 'Consent Management', 'Privacy Notices'],
            'non_compliance': ['Consent Management', 'Data Minimization', 'Retention Policies']
        }
        return pet_map.get(threat_type, [])
    
    def _get_related_dpdp_principles(self, threat_type: str) -> List[str]:
        """Get DPDP Act 2023 principles related to threat"""
        dpdp_map = {
            'linkability': ['Purpose Limitation', 'Data Minimization'],
            'identifiability': ['Security & Integrity', 'Data Minimization'],
            'non_repudiation': ['Accountability', 'Transparency & Notice'],
            'detectability': ['Data Minimization', 'Security & Integrity'],
            'disclosure': ['Security & Integrity', 'Accountability'],
            'unawareness': ['Transparency & Notice', 'Lawful Basis'],
            'non_compliance': ['Accountability', 'Lawful Basis', 'Data Minimization']
        }
        return dpdp_map.get(threat_type, [])
    
    def map_dpdp_compliance(self, user_data: Dict, mitigations_enabled: Dict) -> Dict:
        """
        Calculate DPDP Act 2023 (India's Digital Personal Data Protection Act) compliance based on data and mitigations
        """
        compliance = {}
        
        # Lawful Basis for Processing
        lawful_basis_score = 40
        if user_data.get('consent_given'):
            lawful_basis_score += 30
        if user_data.get('privacy_policy_accepted'):
            lawful_basis_score += 30
        compliance['lawful_basis'] = min(100, lawful_basis_score)
        
        # Purpose Limitation
        purpose_score = 50
        if user_data.get('data_minimization_enabled'):
            purpose_score += 50
        compliance['purpose_limitation'] = min(100, purpose_score)
        
        # Data Minimization (Critical under DPDP Act)
        minimization_score = 40
        health_fields = ['heart_rate', 'steps', 'calories', 'sleep_hours']
        fields_collected = sum(1 for f in health_fields if user_data.get(f))
        minimization_score += (4 - fields_collected) * 15  # Fewer fields = higher score
        if user_data.get('data_minimization_enabled'):
            minimization_score += 35
        compliance['data_minimization'] = min(100, minimization_score)
        
        # Accuracy and Storage Limitation
        accuracy_score = 50
        if user_data.get('data_retention_period'):
            accuracy_score += 25
        if user_data.get('right_to_erasure_enabled'):
            accuracy_score += 25
        compliance['accuracy_storage'] = min(100, accuracy_score)
        
        # Security and Integrity (Strong requirement under DPDP Act)
        security_score = 35
        if user_data.get('encryption_enabled'):
            security_score += 35
        if user_data.get('access_control_enabled'):
            security_score += 20
        if user_data.get('password_hashed'):
            security_score += 10
        compliance['security_integrity'] = min(100, security_score)
        
        # Transparency and Notice
        transparency_score = 45
        if user_data.get('privacy_policy_accepted'):
            transparency_score += 30
        if user_data.get('user_aware_of_tracking'):
            transparency_score += 25
        compliance['transparency_notice'] = min(100, transparency_score)
        
        # Calculate overall DPDP Act 2023 compliance
        overall = sum(compliance.values()) / len(compliance)
        compliance['overall_compliance'] = round(overall, 2)
        
        return compliance
    
    # Maintain backward compatibility
    def map_gdpr_compliance(self, user_data: Dict, mitigations_enabled: Dict) -> Dict:
        """Legacy method - redirects to DPDP compliance"""
        return self.map_dpdp_compliance(user_data, mitigations_enabled)
    
    def recommend_pets(self, user_data: Dict) -> List[Dict]:
        """
        Recommend Privacy Enhancing Technologies based on threats
        """
        threats = self.analyze_linddun_threats(user_data)
        pets_recommended = {}
        
        for threat in threats:
            for pet in threat['pets']:
                if pet not in pets_recommended:
                    pets_recommended[pet] = {
                        'name': pet,
                        'related_threats': [],
                        'impact': '',
                        'implementation': ''
                    }
                pets_recommended[pet]['related_threats'].append(threat['title'])
        
        # Add implementation details
        pet_details = {
            'Encryption (AES-256)': {
                'impact': 'Protects confidentiality of stored health data',
                'implementation': 'Use AES-256 for database encryption'
            },
            'Pseudonymization': {
                'impact': 'Reduces identifiability risk',
                'implementation': 'Replace direct identifiers with tokens'
            },
            'Tokenization': {
                'impact': 'Masks personal identifiers',
                'implementation': 'Replace sensitive fields with tokens'
            },
            'Anonymous IDs': {
                'impact': 'Breaks linkability of activities',
                'implementation': 'Use randomly generated IDs instead of user IDs'
            },
            'Data Anonymization': {
                'impact': 'Makes data non-identifiable',
                'implementation': 'Remove or generalize identifying information'
            },
            'Access Control': {
                'impact': 'Limits unauthorized disclosure',
                'implementation': 'Implement role-based access control'
            },
            'Audit Logs': {
                'impact': 'Enables accountability',
                'implementation': 'Log all data access and modifications'
            },
            'Data Masking': {
                'impact': 'Hides sensitive data values',
                'implementation': 'Mask PII in logs and reports'
            },
            'Transparency Tools': {
                'impact': 'Increases user awareness',
                'implementation': 'Provide data collection and usage dashboard'
            },
            'Consent Management': {
                'impact': 'Ensures legal compliance',
                'implementation': 'Implement consent tracking system'
            },
            'Privacy Notices': {
                'impact': 'Informs users about data practices',
                'implementation': 'Display privacy policies and notices'
            },
            'Retention Policies': {
                'impact': 'Ensures data not kept longer than needed',
                'implementation': 'Set data deletion schedules'
            }
        }
        
        for pet_name, details in pet_details.items():
            if pet_name in pets_recommended:
                pets_recommended[pet_name].update(details)
        
        return list(pets_recommended.values())
    
    def simulate_attack(self, user_data: Dict, attack_type: str) -> Dict:
        """
        Simulate privacy attacks to show real-time impact on scores
        """
        simulated_data = user_data.copy()
        attack_impact = {
            'attack_type': attack_type,
            'before': self.calculate_privacy_score(user_data),
            'after': None,
            'delta': None,
            'description': ''
        }
        
        if attack_type == 'data_leak':
            simulated_data['encryption_enabled'] = False
            simulated_data['access_control_enabled'] = False
            attack_impact['description'] = 'Unencrypted health records exposed publicly'
        
        elif attack_type == 'identity_linking':
            simulated_data['pseudonymization_enabled'] = False
            simulated_data['anonymized_id'] = None
            attack_impact['description'] = 'Attacker links health data to user identity'
        
        elif attack_type == 'unauthorized_admin_access':
            simulated_data['admin_unrestricted_access'] = True
            simulated_data['access_control_enabled'] = False
            attack_impact['description'] = 'Admin gains unrestricted access to all health records'
        
        elif attack_type == 'consent_bypass':
            simulated_data['consent_given'] = False
            simulated_data['privacy_policy_accepted'] = False
            attack_impact['description'] = 'User data collected without valid consent'
        
        elif attack_type == 'behavioral_tracking':
            simulated_data['activity_logs'] = True
            simulated_data['user_aware_of_tracking'] = False
            attack_impact['description'] = 'Hidden activity tracking enabled'
        
        attack_impact['after'] = self.calculate_privacy_score(simulated_data)
        attack_impact['delta'] = {
            k: attack_impact['before'][k] - attack_impact['after'][k]
            for k in attack_impact['before']
        }
        
        return attack_impact


def get_privacy_engine() -> PrivacyEngine:
    """Factory function to get privacy engine instance"""
    return PrivacyEngine()
