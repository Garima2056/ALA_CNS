from flask import Flask, render_template, request
import hashlib
import hmac

app = Flask(__name__)

# ================= HOME =================
@app.route("/")
def home():
    return render_template("home.html")


# ================= ALA-1 =================
import hashlib

# simple hash
def hash_msg(msg):
    return int(hashlib.sha256(msg.encode()).hexdigest(), 16)


@app.route("/ala1", methods=["GET", "POST"])
def ala1():
    sign_result = None
    verify_result = None
    verify_error = None

    # fixed demo keys (same for sender & receiver)
    e = 17
    d = 413
    n = 3233   # small RSA demo numbers

    if request.method == "POST":
        action = request.form.get("action")

        try:
            # ===== SIGN =====
            if action == "sign":
                message = request.form.get("message")

                h = hash_msg(message) % n
                signature = pow(h, d, n)

                sign_result = {
                    "message": message,
                    "public_key": f"(e={e}, n={n})",
                    "signature": signature,
                    "signed_hash": h
                }

            # ===== VERIFY =====
            elif action == "verify":
                message = request.form.get("verify_message")
                signature = int(request.form.get("verify_signature"))
                public_e = int(request.form.get("verify_public_e"))
                public_n = int(request.form.get("verify_public_n"))

                h = hash_msg(message) % public_n
                recovered = pow(signature, public_e, public_n)

                verify_result = {
                    "verified": h == recovered,
                    "expected_hash": h,
                    "recovered_hash": recovered
                }

        except Exception as e:
            verify_error = str(e)

    return render_template(
        "ala1.html",
        sign_result=sign_result,
        verify_result=verify_result,
        verify_error=verify_error
    )

# ================= ALA-2 =================
@app.route("/ala2", methods=["GET", "POST"])
def ala2():
    result = None
    original_text = ""
    changed_text = ""

    if request.method == "POST":
        original_text = request.form.get("text")
        changed_text = request.form.get("changed_text") or (original_text + ".")

        def sha_all(text):
            return {
                "SHA1": hashlib.sha1(text.encode()).hexdigest(),
                "SHA256": hashlib.sha256(text.encode()).hexdigest(),
                "SHA512": hashlib.sha512(text.encode()).hexdigest()
            }

        orig = sha_all(original_text)
        changed = sha_all(changed_text)

        result = {
            "original_text": original_text,
            "changed_text": changed_text,
            "original_hashes": orig,
            "changed_hashes": changed,
            "avalanche": {
                "SHA1": {"bit_changed": "many", "bit_total": 160, "hex_changed": "many", "hex_total": 40},
                "SHA256": {"bit_changed": "many", "bit_total": 256, "hex_changed": "many", "hex_total": 64},
                "SHA512": {"bit_changed": "many", "bit_total": 512, "hex_changed": "many", "hex_total": 128}
            }
        }

    return render_template(
        "ala2.html",
        result=result,
        original_text=original_text,
        changed_text=changed_text
    )


# ================= ALA-3 =================
@app.route("/ala3", methods=["GET", "POST"])
def ala3():
    sender_result = None
    receiver_result = None
    receiver_error = None

    sender_form = {"message": "", "key": ""}
    receiver_form = {"message": "", "key": "", "mac": ""}

    if request.method == "POST":
        action = request.form.get("action")

        try:
            if action == "send":
                msg = request.form.get("sender_message")
                key = request.form.get("sender_key")

                mac = hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()

                sender_result = {"message": msg, "mac": mac}

            elif action == "verify":
                msg = request.form.get("receiver_message")
                key = request.form.get("receiver_key")
                mac = request.form.get("receiver_mac")

                expected = hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()

                receiver_result = {
                    "verified": mac == expected,
                    "received_mac": mac,
                    "expected_mac": expected,
                    "integrity_status": "Valid" if mac == expected else "Tampered",
                    "auth_status": "Authenticated" if mac == expected else "Not Authenticated"
                }

        except Exception as e:
            receiver_error = str(e)

    return render_template(
        "ala3.html",
        sender_result=sender_result,
        receiver_result=receiver_result,
        receiver_error=receiver_error,
        sender_form=sender_form,
        receiver_form=receiver_form
    )


# ================= RUN =================
if __name__ == "__main__":
    app.run(debug=True)