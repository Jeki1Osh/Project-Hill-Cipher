from math import gcd
from flask import Flask, render_template, request

app = Flask(__name__)

# ---------- Hill Cipher logic (2x2 and 3x3 key) ----------

def to_nums(text):
    # A=0 ... Z=25; non-letters are ignored
    return [ord(c) - 65 for c in text.upper() if c.isalpha()]

def to_text(nums):
    return "".join(chr(n + 65) for n in nums)

def get_key(form, size):
    return [
        [int(form[f"k_{r}_{c}"]) for c in range(size)]
        for r in range(size)
    ]

def determinant(K):
    n = len(K)
    if n == 2:
        raw = K[0][0] * K[1][1] - K[0][1] * K[1][0]
        formula = f"({K[0][0]} × {K[1][1]}) - ({K[0][1]} × {K[1][0]}) = {raw}"
        return raw % 26, formula
    # 3x3 determinant
    a, b, c = K[0]
    d, e, f = K[1]
    g, h, i = K[2]
    raw = a * (e * i - f * h) - b * (d * i - f * g) + c * (d * h - e * g)
    formula = f"{a}({e}·{i}-{f}·{h}) - {b}({d}·{i}-{f}·{g}) + {c}({d}·{h}-{e}·{g}) = {raw}"
    return raw % 26, formula

def inverse_key(K):
    det, _ = determinant(K)
    if gcd(det, 26) != 1:
        return None
    inv = pow(det, -1, 26)
    n = len(K)
    if n == 2:
        return [
            [(K[1][1] * inv) % 26, (-K[0][1] * inv) % 26],
            [(-K[1][0] * inv) % 26, (K[0][0] * inv) % 26],
        ]
    # 3x3 adjugate * inv mod 26
    adj = [[0] * 3 for _ in range(3)]
    for r in range(3):
        for c in range(3):
            minor = [
                [K[i][j] for j in range(3) if j != c]
                for i in range(3) if i != r
            ]
            cof = ((-1) ** (r + c)) * (minor[0][0] * minor[1][1] - minor[0][1] * minor[1][0])
            adj[c][r] = (cof * inv) % 26
    return adj

def hill_with_steps(text, K, mode="encrypt"):
    n = len(K)
    nums = to_nums(text)
    padded = list(nums)
    while len(padded) % n != 0:
        padded.append(23)  # pad with 'X'

    det, det_formula = determinant(K)
    g = gcd(det, 26)
    inv_det = pow(det, -1, 26) if g == 1 else None
    inv_K = inverse_key(K) if g == 1 else None

    matrix_used = K if mode == "encrypt" else inv_K
    out = []
    blocks = []
    block_steps = []

    if matrix_used is not None:
        for i in range(0, len(padded), n):
            blk = padded[i:i + n]
            blocks.append(blk)
            raw_vec = []
            mod_vec = []
            for r in range(n):
                val = sum(matrix_used[r][c] * blk[c] for c in range(n))
                raw_vec.append(val)
                mod_vec.append(val % 26)
            out.extend(mod_vec)
            block_steps.append({
                "index": (i // n) + 1,
                "input": blk,
                "raw": raw_vec,
                "mod": mod_vec,
                "letters": to_text(mod_vec),
            })

    return {
        "input_letters": to_text(padded),
        "input_nums": padded,
        "blocks": blocks,
        "block_steps": block_steps,
        "output_nums": out,
        "output_text": to_text(out),
        "det": det,
        "det_formula": det_formula,
        "gcd": g,
        "inv_det": inv_det,
        "inv_K": inv_K,
        "is_valid": g == 1,
    }

# ---------- Routes ----------

def default_key(size):
    if size == 3:
        return [[6, 24, 1], [13, 16, 10], [20, 17, 15]]
    return [[3, 3], [2, 5]]

@app.route("/", methods=["GET", "POST"])
@app.route("/decrypt", methods=["GET", "POST"])
def index():
    if request.args.get("mode") in ("encrypt", "decrypt"):
        mode = request.args.get("mode")
    elif request.path == "/decrypt":
        mode = "decrypt"
    else:
        mode = "encrypt"
    size = 2
    text = "HELP" if mode == "encrypt" else "HIAT"
    K = default_key(size)
    error = None

    if request.method == "POST":
        mode = request.form.get("mode", mode)
        size = int(request.form.get("size", 2))
        if size not in (2, 3):
            size = 2
        text = request.form.get("text", "")
        try:
            K = get_key(request.form, size)
        except (ValueError, KeyError):
            error = "Semua elemen matriks kunci harus berupa bilangan bulat."
            K = default_key(size)

    calc = hill_with_steps(text, K, mode=mode)
    if request.method == "POST" and not error:
        if not to_nums(text):
            error = "Masukkan minimal satu huruf A-Z."
        elif mode == "decrypt" and not calc["is_valid"]:
            error = f"Matriks kunci tidak valid untuk dekripsi (det(K) = {calc['det']}, gcd({calc['det']}, 26) = {calc['gcd']} ≠ 1)."

    return render_template(
        "index.html",
        active_page="beranda",
        mode=mode,
        size=size,
        text=text,
        K=K,
        calc=calc,
        error=error,
    )

@app.route("/cara-kerja")
def cara_kerja():
    return render_template("cara_kerja.html", active_page="cara_kerja")

@app.route("/tentang")
def tentang():
    return render_template("tentang.html", active_page="tentang")

if __name__ == "__main__":
    app.run(debug=True)
