from math import gcd
from flask import Flask, render_template_string, request
from jinja2 import DictLoader

app = Flask(__name__)

# ---------- Hill Cipher logic (2x2 key) ----------

def to_nums(text):
    # A=0 ... Z=25 (Table 4.1 in the paper); non-letters are ignored
    return [ord(c) - 65 for c in text.upper() if c.isalpha()]

def to_text(nums):
    return "".join(chr(n + 65) for n in nums)

def get_key(form):
    # same idea as HillCipher.py: el1..el4 -> Key = [[el1, el2], [el3, el4]]
    el1, el2, el3, el4 = (int(form[f"el{i}"]) for i in range(1, 5))
    return [[el1, el2],
            [el3, el4]]

def hill(text, K):
    # C = K . P (mod 26), processing the text in blocks of 2 letters
    nums = to_nums(text)
    if len(nums) % 2:
        nums.append(23)  # pad with 'X' if the length is odd
    out = []
    for i in range(0, len(nums), 2):
        p1, p2 = nums[i], nums[i + 1]
        out.append((K[0][0] * p1 + K[0][1] * p2) % 26)
        out.append((K[1][0] * p1 + K[1][1] * p2) % 26)
    return to_text(out)

def inverse_key(K):
    # K^-1 = det^-1 * [[d, -b], [-c, a]] (mod 26)
    det = (K[0][0] * K[1][1] - K[0][1] * K[1][0]) % 26
    if gcd(det, 26) != 1:
        return None  # key is not invertible mod 26
    inv = pow(det, -1, 26)
    return [[K[1][1] * inv % 26, -K[0][1] * inv % 26],
            [-K[1][0] * inv % 26, K[0][0] * inv % 26]]

# ---------- Templates ----------

app.jinja_loader = DictLoader({
    "base": """<!doctype html><html><head><meta charset="utf-8">
<title>Hill Cipher</title>
<style>
 body{font-family:sans-serif;max-width:700px;margin:2rem auto;padding:0 1rem;line-height:1.6}
 nav a{margin-right:1rem} input{padding:.4rem;margin:.2rem}
 input[type=number]{width:4rem} .err{color:#b00} .box{background:#eef;padding:1rem;border-radius:6px}
</style></head><body>
<h1>Hill Cipher</h1>
<nav><a href="/">Encryption</a><a href="/decrypt">Decryption</a>
<a href="/explanation">Explanation</a><a href="/technique">About the Technique</a></nav><hr>
{% block content %}{% endblock %}</body></html>""",

    "cipher": """{% extends "base" %}{% block content %}
<h2>{{ title }}</h2>
<form method="post">
 <p>Text: <input name="text" value="{{ text }}" required size="30"></p>
 <p>Key matrix (2x2):<br>
  <input type="number" name="el1" value="{{ k[0][0] }}"><input type="number" name="el2" value="{{ k[0][1] }}"><br>
  <input type="number" name="el3" value="{{ k[1][0] }}"><input type="number" name="el4" value="{{ k[1][1] }}"></p>
 <button>{{ title }}</button>
</form>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
{% if result %}<div class="box"><p>Result: <b>{{ result }}</b></p>
{% if inv %}<p>Inverse key K<sup>-1</sup> (mod 26): {{ inv }}</p>{% endif %}</div>{% endif %}
{% endblock %}""",

    "explanation": """{% extends "base" %}{% block content %}
<h2>Explanation (step by step)</h2>
<p>Example: plaintext <b>HELLO WORLD</b>, key K = [[2, 1], [3, 4]].</p>
<h3>Encryption: C = K · P (mod 26)</h3>
<ol>
 <li>Convert letters to numbers (A=0, B=1, ... Z=25): H E L L O W O R L D → 7 4 11 11 14 22 14 17 11 3</li>
 <li>Split into blocks of 2: (7,4) (11,11) (14,22) (14,17) (11,3)</li>
 <li>Multiply each block by K, e.g. K · (7,4) = (2·7+1·4, 3·7+4·4) = (18, 37)</li>
 <li>Apply mod 26: (18, 37) → (18, 11)</li>
 <li>Convert back to letters: (18, 11) → SL</li>
 <li>Result: SL HZ YA TG ZT → <b>SLHZYATGZT</b></li>
</ol>
<h3>Decryption: P = K<sup>-1</sup> · C (mod 26)</h3>
<ol>
 <li>det(K) = 2·4 − 1·3 = 5, and the modular inverse of 5 mod 26 is 21 (5·21 = 105 ≡ 1)</li>
 <li>K<sup>-1</sup> = 21 · [[4, −1], [−3, 2]] mod 26 = [[6, 5], [15, 16]]</li>
 <li>Multiply every cipher block by K<sup>-1</sup>, apply mod 26, then convert back to letters.</li>
</ol>
<p><b>Note:</b> if the text length is odd, the program pads it with X.</p>
{% endblock %}""",

    "technique": """{% extends "base" %}{% block content %}
<h2>About the Technique</h2>
<p>Hill Cipher was created by Lester S. Hill in 1929, aiming for a cipher that
frequency analysis could not break.</p>
<ul>
 <li><b>Symmetric key:</b> the same key matrix is used (inverted for decryption).</li>
 <li><b>Block &amp; polyalphabetic cipher:</b> text is split into blocks of n letters, and
 every letter in a block affects the others, so the same letter does not always map to the same ciphertext letter.</li>
 <li><b>Based on matrices and modular arithmetic:</b> C = K·P mod 26 and P = K<sup>-1</sup>·C mod 26.</li>
 <li><b>Key requirement:</b> K must be an invertible n×n matrix. In mod 26 this means gcd(det(K), 26) = 1.
 If not, decryption is impossible.</li>
 <li><b>Security:</b> strong against ciphertext-only attacks, and a larger key is harder to break,
 but it is weak against known-plaintext attacks.</li>
</ul>
<p>Reference: "Teknik Kriptografi Hill Cipher Menggunakan Matriks", Adam Rotal Yuliandaru, IF2123 ITB.</p>
{% endblock %}""",
})

# ---------- Routes ----------

def cipher_page(mode):
    text, result, error, inv = "", None, None, None
    K = [[2, 1], [3, 4]]  # default key
    if request.method == "POST":
        text = request.form["text"]
        try:
            K = get_key(request.form)
            if mode == "encrypt":
                #encryption
                result = hill(text, K)
            else:
                #decryption
                inv = inverse_key(K)
                if inv is None:
                    error = "This key is not invertible mod 26 (gcd(det, 26) must be 1)."
                elif len(to_nums(text)) % 2:
                    error = "Ciphertext length must be even."
                else:
                    result = hill(text, inv)
        except (ValueError, KeyError):
            error = "Key elements must be integers."
    title = "Encryption" if mode == "encrypt" else "Decryption"
    return render_template_string('{% extends "cipher" %}', title=title, text=text,
                                  k=K, result=result, error=error, inv=inv)

@app.route("/", methods=["GET", "POST"])
def encrypt():
    return cipher_page("encrypt")

@app.route("/decrypt", methods=["GET", "POST"])
def decrypt():
    return cipher_page("decrypt")

@app.route("/explanation")
def explanation():
    return render_template_string('{% extends "explanation" %}')

@app.route("/technique")
def technique():
    return render_template_string('{% extends "technique" %}')

if __name__ == "__main__":
    app.run(debug=True)
