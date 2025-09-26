from fastapi import FastAPI, HTTPException, Form
from fastapi.middleware.cors import CORSMiddleware
import mysql.connector
from passlib.hash import bcrypt

app = FastAPI()

# Allow React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000"
    ],  # allow both localhost and 127.0.0.1
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Connect to MySQL (XAMPP)
def get_db():
    conn = mysql.connector.connect(
        host="localhost",
        user="root",
        password="",  # your XAMPP password
        database="testing_db"
    )
    return conn


@app.post("/register")
def register(username: str = Form(...), email: str = Form(...), password: str = Form(...)):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    hashed_pw = bcrypt.hash(password)

    try:
        cursor.execute(
            "INSERT INTO user (roles_id, username, email, password) VALUES (%s, %s, %s, %s)",
            (1, username, email, hashed_pw)  # default role_id=1
        )
        conn.commit()
    except mysql.connector.Error as err:
        raise HTTPException(status_code=400, detail=str(err))
    finally:
        cursor.close()
        conn.close()
    return {"message": "User registered successfully"}


@app.post("/login")
def login(username: str = Form(...), password: str = Form(...)):
    """
    Accepts 'username' field from frontend but searches by email in DB.
    (frontend sends formData.append("username", email))
    """
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    # now use email for lookup:
    cursor.execute("SELECT * FROM user WHERE email=%s", (username,))
    user = cursor.fetchone()
    cursor.close()
    conn.close()

    if not user or not bcrypt.verify(password, user['password']):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    return {
        "message": "Login successful",
        "user": {
            "id": user['user_id'],
            "username": user['username'],
            "email": user['email']
        }
    }
