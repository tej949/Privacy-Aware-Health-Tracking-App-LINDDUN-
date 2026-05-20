from flask import Flask, render_template, request, redirect
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
db = SQLAlchemy(app)

# ---------------- DATABASE ----------------

class User(db.Model):

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100))
    age = db.Column(db.String(10))
    email = db.Column(db.String(100))
    password = db.Column(db.String(100))

    heart_rate = db.Column(db.String(20))
    steps = db.Column(db.String(20))
    calories = db.Column(db.String(20))
    sleep_hours = db.Column(db.String(20))

# ---------------- ROUTES ----------------

@app.route('/')
def login():
    return render_template('login.html')

@app.route('/register')
def register():
    return render_template('register.html')

@app.route('/create_user', methods=['POST'])
def create_user():

    user = User(
        name=request.form['name'],
        age=request.form['age'],
        email=request.form['email'],
        password=request.form['password'],
        heart_rate=request.form['heart_rate'],
        steps=request.form['steps'],
        calories=request.form['calories'],
        sleep_hours=request.form['sleep_hours']
    )

    db.session.add(user)
    db.session.commit()

    return redirect('/dashboard')

@app.route('/dashboard')
def dashboard():

    users = User.query.all()

    return render_template('dashboard.html', users=users)

@app.route('/threats')
def threats():
    return render_template('threats.html')

@app.route('/secure')
def secure():
    return render_template('secure.html')

# ---------------- MAIN ----------------

if __name__ == '__main__':

    with app.app_context():
        db.create_all()

    app.run(debug=True)