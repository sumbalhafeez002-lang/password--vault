import base64
import hashlib
import secrets
import streamlit as st
from cryptography.fernet import Fernet
from supabase import Client, create_client

st.set_page_config(page_title="Password & Notes Vault", page_icon="🔐", layout="centered")

def get_supabase() -> Client:
    if "SUPABASE_URL" not in st.secrets or "SUPABASE_KEY" not in st.secrets:
        st.error("Missing SUPABASE_URL or SUPABASE_KEY in Streamlit Secrets.")
        st.stop()
    return create_client(st.secrets["SUPABASE_URL"], st.secrets["SUPABASE_KEY"])

def hash_value(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

def get_cipher(access_code: str) -> Fernet:
    digest = hashlib.sha256(access_code.encode("utf-8")).digest()
    key = base64.urlsafe_b64encode(digest)
    return Fernet(key)

def encrypt_secret(secret: str, access_code: str) -> str:
    return get_cipher(access_code).encrypt(secret.encode("utf-8")).decode("utf-8")

def decrypt_secret(token: str, access_code: str) -> str:
    return get_cipher(access_code).decrypt(token.encode("utf-8")).decode("utf-8")

supabase = get_supabase()

if "user" not in st.session_state:
    st.session_state.user = None
if "vault_unlocked" not in st.session_state:
    st.session_state.vault_unlocked = False
if "access_code_active" not in st.session_state:
    st.session_state.access_code_active = None
if "new_access_code" not in st.session_state:
    st.session_state.new_access_code = None

st.title("🔐 Password & Notes Vault")
st.caption("Prototype: Login ke baad bhi aapka vault lock rahega jab tak Access Code na dalein.")

if st.session_state.user is None:
    tab_login, tab_signup = st.tabs(["Login", "Sign Up"])

    with tab_login:
        with st.form("login_form"):
            username = st.text_input("Username").strip().lower()
            master_password = st.text_input("Master Password", type="password")
            submitted = st.form_submit_button("Login")

        if submitted:
            if not username or not master_password:
                st.warning("Username aur Master Password dono likhein.")
            else:
                res = (
                    supabase.table("users")
                    .select("id, username, master_password, access_code")
                    .eq("username", username)
                    .execute()
                )
                rows = res.data or []
                if not rows or rows[0]["master_password"] != hash_value(master_password):
                    st.error("Galat username ya master password.")
                else:
                    st.session_state.user = rows[0]
                    st.session_state.vault_unlocked = False
                    st.session_state.access_code_active = None
                    st.rerun()

    with tab_signup:
        with st.form("signup_form"):
            new_username = st.text_input("Choose Username").strip().lower()
            new_password = st.text_input("Choose Master Password", type="password")
            confirm_password = st.text_input("Confirm Master Password", type="password")
            submitted = st.form_submit_button("Create Account & Generate Access Code")

        if submitted:
            if not new_username or not new_password:
                st.warning("Username aur Master Password zaroori hain.")
            elif new_password != confirm_password:
                st.error("Dono passwords match nahi kar rahe.")
            else:
                existing = (
                    supabase.table("users").select("id").eq("username", new_username).execute()
                )
                if existing.data:
                    st.error("Yeh username pehle se maujood hai.")
                else:
                    code = f"{secrets.randbelow(900000) + 100000}"
                    insert_res = (
                        supabase.table("users")
                        .insert(
                            {
                                "username": new_username,
                                "master_password": hash_value(new_password),
                                "access_code": hash_value(code),
                            }
                        )
                        .execute()
                    )
                    if insert_res.data:
                        st.session_state.new_access_code = code
                        st.success("Account ban gaya! Neeche apna 6-digit Access Code save kar lein.")
                    else:
                        st.error("Account create nahi ho saka. Supabase tables check karein.")

        if st.session_state.new_access_code:
            st.warning(f"Aapka Access Code: **{st.session_state.new_access_code}**")
            st.caption("Isay kahin safe jagah likh lein—vault unlock karne ke liye yahi chahiye hoga.")

else:
    user = st.session_state.user
    col_top1, col_top2 = st.columns([3, 1])
    with col_top1:
        st.write(f"Logged in as: **{user['username']}**")
    with col_top2:
        if st.button("Logout"):
            st.session_state.user = None
            st.session_state.vault_unlocked = False
            st.session_state.access_code_active = None
            st.session_state.new_access_code = None
            st.rerun()

    st.divider()

    if not st.session_state.vault_unlocked:
        st.subheader("🔒 Vault Locked")
        st.info("Apne passwords aur notes dekhne ya save karne ke liye apna 6-digit Access Code dalein.")
        with st.form("unlock_form"):
            entered_code = st.text_input("6-Digit Access Code", type="password", max_chars=6).strip()
            unlock_btn = st.form_submit_button("Unlock Vault")

        if unlock_btn:
            if hash_value(entered_code) == user["access_code"]:
                st.session_state.vault_unlocked = True
                st.session_state.access_code_active = entered_code
                st.rerun()
            else:
                st.error("Access Code galat hai. Access deny kar diya gaya.")

    else:
        col_u1, col_u2 = st.columns([3, 1])
        with col_u1:
            st.subheader("🔓 Vault Unlocked")
        with col_u2:
            if st.button("Lock Vault"):
                st.session_state.vault_unlocked = False
                st.session_state.access_code_active = None
                st.rerun()

        with st.form("add_item_form", clear_on_submit=True):
            st.markdown("#### Naya Password ya Note Save Karein")
            platform = st.text_input("Platform / Title (e.g., Gmail, Facebook, Bank)")
            account_email = st.text_input("Email / Username (optional)")
            secret = st.text_area("Password ya Important Note")
            save_btn = st.form_submit_button("Save to Vault")

        if save_btn:
            if not platform.strip() or not secret.strip():
                st.warning("Platform aur Password/Note dono zaroori hain.")
            else:
                encrypted_secret = encrypt_secret(secret.strip(), st.session_state.access_code_active)
                supabase.table("vault_items").insert(
                    {
                        "user_id": user["id"],
                        "platform": platform.strip(),
                        "account_email": account_email.strip() or None,
                        "encrypted_secret": encrypted_secret,
                    }
                ).execute()
                st.success("Encrypted entry save ho gayi!")
                st.rerun()

        st.divider()
        search_query = st.text_input("Search saved items").strip().lower()

        items_res = (
            supabase.table("vault_items")
            .select("id, platform, account_email, encrypted_secret, created_at")
            .eq("user_id", user["id"])
            .order("created_at", desc=True)
            .execute()
        )
        items = items_res.data or []

        if search_query:
            items = [
                it
                for it in items
                if search_query in (it.get("platform") or "").lower()
                or search_query in (it.get("account_email") or "").lower()
            ]

        if not items:
            st.caption("Abhi koi saved item nahi mila.")
        else:
            for item in items:
                with st.expander(f"{item['platform']} — {item.get('account_email') or 'No email'}"):
                    try:
                        plain_secret = decrypt_secret(
                            item["encrypted_secret"], st.session_state.access_code_active
                        )
                        st.code(plain_secret, language=None)
                    except Exception:
                        st.error("Decrypt nahi ho saka.")

                    if st.button("Delete", key=f"del_{item['id']}"):
                        supabase.table("vault_items").delete().eq("id", item["id"]).execute()
                        st.rerun()
