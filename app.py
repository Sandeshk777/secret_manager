from flask import Flask, render_template, request, redirect, url_for, flash
from secret_core import Store
from cryptography.hazmat.primitives import constant_time

import os

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-only-change-me")

DB_PATH = os.environ.get("SECRET_MANAGER_DB", "secrets.db")

def _store():
    return Store(DB_PATH)

@app.route("/")
def index():
    store = _store()
    try:
        secrets = store.list()
    except Exception:
        secrets = []
    finally:
        store.close()
    return render_template("index.html", secrets=secrets)

@app.route("/init", methods=["GET", "POST"])
def init_db():
    if request.method == "POST":
        pw = request.form.get("passphrase", "")
        store = _store()
        try:
            created = store.init(pw)
            if created:
                flash("Database initialized successfully.", "success")
            else:
                flash("Database already initialized.", "info")
            return redirect(url_for("index"))
        except Exception as e:
            flash(f"Init failed: {e}", "error")
        finally:
            store.close()
    return render_template("init.html")

@app.route("/secrets/new", methods=["GET", "POST"])
def put_secret():
    if request.method == "POST":
        pw = request.form.get("passphrase", "")
        name = request.form.get("name", "").strip()
        value = request.form.get("value", "").encode("utf-8")
        version_raw = request.form.get("version", "").strip()
        version = int(version_raw) if version_raw else None

        store = _store()
        try:
            ctx = store.load_crypto(pw)
            if not value:
                flash("No secret value provided.", "error")
            else:
                v = store.put(ctx, name, value, version=version)
                flash(f"Stored: secret://{name}#v{v}", "success")
                return redirect(url_for("index"))
        except Exception as e:
            flash(f"Store failed: {e}", "error")
        finally:
            store.close()
    return render_template("put.html")

@app.route("/secrets/<name>", methods=["GET", "POST"])
def get_secret(name):
    value = None
    if request.method == "POST":
        pw = request.form.get("passphrase", "")
        version_raw = request.form.get("version", "").strip()
        version = int(version_raw) if version_raw else None
        store = _store()
        try:
            ctx = store.load_crypto(pw)
            pt = store.get(ctx, name, version)
            value = pt.decode("utf-8", errors="replace")
        except Exception as e:
            flash(f"Get failed: {e}", "error")
        finally:
            store.close()
    return render_template("get.html", name=name, value=value)

@app.route("/secrets/<name>/versions")
def versions(name):
    store = _store()
    rows = []
    try:
        rows = store.versions(name)
    except Exception as e:
        flash(f"Versions failed: {e}", "error")
    finally:
        store.close()
    return render_template("versions.html", name=name, rows=rows)

@app.route("/secrets/<name>/delete", methods=["POST"])
def delete_latest(name):
    store = _store()
    try:
        changed = store.delete(name, None)
        if changed:
            flash(f"Deleted latest version of {name}.", "warn")
        else:
            flash("Nothing deleted (already deleted or not found).", "info")
    except Exception as e:
        flash(f"Delete failed: {e}", "error")
    finally:
        store.close()
    return redirect(url_for("index"))

@app.route("/secrets/<name>/delete/<int:version>", methods=["POST"])
def delete_specific(name, version):
    store = _store()
    try:
        changed = store.delete(name, version)
        if changed:
            flash(f"Deleted {name} v{version}.", "warn")
        else:
            flash("Nothing deleted (already deleted or not found).", "info")
    except Exception as e:
        flash(f"Delete failed: {e}", "error")
    finally:
        store.close()
    return redirect(url_for("versions", name=name))

@app.route("/rotate-key", methods=["GET", "POST"])
def rotate_key():
    if request.method == "POST":
        old_pw = request.form.get("old_passphrase", "")
        new_pw1 = request.form.get("new_passphrase", "")
        new_pw2 = request.form.get("confirm_passphrase", "")
        if not constant_time.bytes_eq(new_pw1.encode(), new_pw2.encode()):
            flash("New passphrases do not match.", "error")
            return redirect(url_for("rotate_key"))
        store = _store()
        try:
            store.rotate_key(old_pw, new_pw1)
            flash("Key rotation completed.", "success")
            return redirect(url_for("index"))
        except Exception as e:
            flash(f"Rotate-key failed: {e}", "error")
        finally:
            store.close()
    return render_template("rotate.html")


if __name__ == "__main__":
    app.run(debug=True)
