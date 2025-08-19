# from flask import Flask, render_template_string, request
# import math, re, string

# app = Flask(__name__)

# LOWER = set(string.ascii_lowercase)
# UPPER = set(string.ascii_uppercase)
# DIGIT = set(string.digits)
# SYMBOLS = set(string.punctuation)

# def char_pool_size(pw: str) -> int:
#     has_lower = any(c in LOWER for c in pw)
#     has_upper = any(c in UPPER for c in pw)
#     has_digit = any(c in DIGIT for c in pw)
#     has_symbol = any(c in SYMBOLS for c in pw)
#     R = 0
#     if has_lower: R += 26
#     if has_upper: R += 26
#     if has_digit: R += 10
#     if has_symbol: R += 33
#     return R if R else len(set(pw))

# def entropy_bits(pw: str) -> float:
#     if not pw: return 0.0
#     R = char_pool_size(pw)
#     return len(pw) * math.log2(R) if R > 1 else 0.0

# def rate_strength(bits: float) -> str:
#     if bits < 28: return "Very Weak"
#     if bits < 36: return "Weak"
#     if bits < 60: return "Moderate"
#     if bits < 80: return "Strong"
#     return "Very Strong"

# def find_issues(pw: str):
#     issues = []
#     if len(pw) < 12: issues.append("Use at least 12 characters.")
#     if not any(c in LOWER for c in pw): issues.append("Add lowercase letters.")
#     if not any(c in UPPER for c in pw): issues.append("Add uppercase letters.")
#     if not any(c in DIGIT for c in pw): issues.append("Add digits.")
#     if not any(c in SYMBOLS for c in pw): issues.append("Add symbols.")
#     if re.search(r"(.)\1\1", pw): issues.append("Avoid triple repeated characters.")
#     if re.search(r"(?:0123|1234|2345|3456|4567|5678|6789)", pw):
#         issues.append("Avoid numeric sequences.")
#     return issues

# HTML = """
# <!DOCTYPE html>
# <html>
# <head><title>Password Checker</title></head>
# <body>
#     <h2>Password Strength Checker</h2>
#     <form method="POST">
#         <input type="password" name="password" placeholder="Enter password" required>
#         <button type="submit">Check</button>
#     </form>
#     {% if result %}
#     <h3>Result:</h3>
#     <p><b>Password:</b> {{ result.password }}</p>
#     <p><b>Entropy:</b> {{ result.entropy }} bits</p>
#     <p><b>Strength:</b> {{ result.rating }}</p>
#     {% if result.issues %}
#         <ul>
#         {% for issue in result.issues %}
#             <li>{{ issue }}</li>
#         {% endfor %}
#         </ul>
#     {% else %}
#         <p style="color:green;">Looks good ✅</p>python app.py
#     {% endif %}
#     {% endif %}
# </body>
# </html>
# """

# @app.route("/", methods=["GET","POST"])
# def index():
#     result = None
#     if request.method == "POST":
#         pw = request.form.get("password","")
#         bits = entropy_bits(pw)
#         rating = rate_strength(bits)
#         issues = find_issues(pw)
#         result = {"password": pw, "entropy": f"{bits:.2f}", "rating": rating, "issues": issues}
#     return render_template_string(HTML, result=result)

# if __name__ == "__main__":
#     app.run(debug=True)


# import hashlib
# import requests

# def check_pwned_password(password: str) -> int:
#     # Hash password using SHA1
#     sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
#     prefix, suffix = sha1[:5], sha1[5:]
    
#     # Query Have I Been Pwned API
#     url = f"https://api.pwnedpasswords.com/range/{prefix}"
#     res = requests.get(url)
    
#     if res.status_code != 200:
#         return -1  # error
    
#     # Check if suffix appears in response
#     hashes = (line.split(':') for line in res.text.splitlines())
#     for h, count in hashes:
#         if h == suffix:
#             return int(count)  # number of times seen
#     return 0  # not found



from flask import Flask, render_template, request
import math
import requests
import hashlib

app = Flask(__name__)

# Function to calculate entropy (strength)
def calculate_entropy(password: str) -> float:
    charset = 0
    if any(c.islower() for c in password):
        charset += 26
    if any(c.isupper() for c in password):
        charset += 26
    if any(c.isdigit() for c in password):
        charset += 10
    if any(c in "!@#$%^&*()-_=+[{]}\\|;:'\",<.>/?`~" for c in password):
        charset += 32
    if charset == 0:
        return 0
    entropy = len(password) * math.log2(charset)
    return round(entropy, 2)

# Function to classify password strength
def classify_strength(entropy: float) -> str:
    if entropy < 28:
        return "Very Weak"
    elif entropy < 36:
        return "Weak"
    elif entropy < 60:
        return "Reasonable"
    elif entropy < 128:
        return "Strong"
    else:
        return "Very Strong"

# Function to check password with Have I Been Pwned API (k-anonymity)
def check_pwned(password: str) -> int:
    sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    response = requests.get(url)
    if response.status_code != 200:
        return -1  # API error
    hashes = (line.split(':') for line in response.text.splitlines())
    for h, count in hashes:
        if h == suffix:
            return int(count)
    return 0

@app.route("/", methods=["GET", "POST"])
def index():
    strength = None
    pwned_count = None

    if request.method == "POST":
        password = request.form["password"]

        # Check strength
        entropy = calculate_entropy(password)
        strength = classify_strength(entropy)

        # Check Have I Been Pwned
        pwned_count = check_pwned(password)

    return render_template("index.html", strength=strength, pwned=pwned_count)

if __name__ == "__main__":
    app.run(debug=True)
