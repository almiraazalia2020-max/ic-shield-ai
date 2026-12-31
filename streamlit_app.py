import base64, ipaddress, re, socket, os
from urllib.parse import urlparse
from pathlib import Path
import joblib
import requests
import streamlit as st
from openphish_eu_api import OpenPhishEU

st.set_page_config(page_title="IC-Shield AI", page_icon="🛡️", layout="wide")
st.title("🛡️ IC-Shield AI")
st.subheader("Your Smart Digital Safety Companion")
st.caption("Demo V4.1  ·  Indonesian message classifier  ·  TF-IDF + Logistic Regression")
st.info("Gunakan pesan contoh. Jangan masukkan data pribadi, kata sandi, OTP atau tautan rahasia. Teks diproses di server demo.")

with st.expander("Tentang dan batasan aplikasi"):
    st.markdown("""
    - Klasifikasi pesan menggunakan model lokal (TF-IDF + Logistic Regression).
    - Pemeriksaan URL menggunakan VirusTotal, Google Safe Browsing, dan OpenPhish.eu (tanpa API key).
    - Hasil bersifat indikatif, bukan jaminan keamanan.
    - Jangan masukkan password, OTP, URL privat, tautan reset password, atau informasi rahasia.
    - URL yang dikirim ke penyedia pihak ketiga dapat disimpan/dibagikan sesuai kebijakan layanan.
    """)

def secret(key):
    try:
        return str(st.secrets.get(key, "")).strip()
    except Exception:
        return os.getenv(key, "").strip()

VT_KEY = secret("VIRUSTOTAL_API_KEY")
GSB_KEY = secret("GOOGLE_SAFEBROWSING_API_KEY")

@st.cache_resource
def load_model():
    return joblib.load(Path(__file__).with_name("ic_shield_model_v41_candidate.pkl"))

def extract_urls(text):
    found = re.findall(r"""https?://[^\s<>"']+|www\.[^\s<>"']+""", text, flags=re.I)
    result = []
    for u in found:
        u = u.rstrip(".,;:!?)]}")
        if u.lower().startswith("www."):
            u = "https://" + u
        if u not in result:
            result.append(u)
    return result

def validate_url(raw):
    try:
        p = urlparse(raw.strip())
        if p.scheme not in ("http", "https") or not p.hostname:
            return False, "Gunakan URL lengkap dengan http:// atau https://."
        if p.query or p.fragment or "?" in raw or "#" in raw:
            return False, "Demo hanya menerima tautan publik tanpa parameter atau fragmen."
        if p.username or p.password:
            return False, "URL dengan informasi login tertanam tidak diperiksa."
        host = p.hostname.encode("idna").decode("ascii")
        if host == "localhost" or host.endswith((".local", ".internal")):
            return False, "Alamat lokal/internal tidak diperiksa."
        try:
            ip = ipaddress.ip_address(host)
            if not ip.is_global:
                return False, "Alamat IP privat/non-publik tidak diperiksa."
        except ValueError:
            try:
                for item in socket.getaddrinfo(host, None):
                    if not ipaddress.ip_address(item[4][0]).is_global:
                        return False, "Host mengarah ke alamat IP privat/non-publik."
            except socket.gaierror:
                return False, "Nama host tidak dapat diverifikasi."
        return True, ""
    except Exception:
        return False, "Format URL tidak valid."

def vt_check(url, submit_unknown):
    if not VT_KEY:
        return ("VirusTotal", "Tidak dikonfigurasi", "API key belum diatur.")
    headers = {"x-apikey": VT_KEY}
    uid = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers=headers, timeout=10)
        if r.status_code == 404 and submit_unknown:
            r = requests.post("https://www.virustotal.com/api/v3/urls",
                              headers=headers, data={"url": url}, timeout=10)
            r.raise_for_status()
            return ("VirusTotal", "Dikirim untuk analisis",
                    "URL dikirim ke VirusTotal; laporan mungkin belum langsung tersedia.")
        if r.status_code == 404:
            return ("VirusTotal", "Belum ada laporan",
                    "URL belum ditemukan. Ini bukan bukti bahwa URL aman.")
        r.raise_for_status()
        stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
        m, s = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        detail = "Malicious: {} | Suspicious: {} | Harmless: {} | Undetected: {}".format(
            m, s, stats.get("harmless", 0), stats.get("undetected", 0))
        status = "Terdeteksi berbahaya" if m else ("Mencurigakan" if s else "Tidak ada deteksi pada hasil tersedia")
        return ("VirusTotal", status, detail)
    except Exception as e:
        return ("VirusTotal", "Gagal diperiksa", "Layanan tidak dapat dihubungi.")

def gsb_check(url):
    if not GSB_KEY:
        return ("Google Safe Browsing", "Tidak dikonfigurasi", "API key belum diatur.")
    payload = {
        "client": {"clientId": "cybershield-ai-student", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                            "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }
    try:
        r = requests.post("https://safebrowsing.googleapis.com/v4/threatMatches:find",
                          params={"key": GSB_KEY}, json=payload, timeout=10)
        if not r.ok:
            try:
                error_message = r.json().get("error", {}).get("message", "Tidak ada detail dari Google.")
            except ValueError:
                error_message = "Respons error Google tidak dapat dibaca."
            return ("Google Safe Browsing", f"Gagal diperiksa (HTTP {r.status_code})", "Layanan tidak tersedia.")
        matches = r.json().get("matches", [])
        if matches:
            kinds = sorted({x.get("threatType", "Ancaman") for x in matches})
            return ("Google Safe Browsing", "Ancaman terdeteksi", ", ".join(kinds))
        return ("Google Safe Browsing", "Tidak ada kecocokan ancaman",
                "Bukan jaminan bahwa URL aman.")
    except Exception as e:
        return ("Google Safe Browsing", "Gagal diperiksa", "Layanan tidak dapat dihubungi.")

@st.cache_resource
def openphish_client():
    return OpenPhishEU()


def openphish_check(url):
    """Panggil hanya setelah pengguna menyetujui pengiriman URL."""
    try:
        data = openphish_client().check_url(url, consent=True)
        status = data.get("status", "unavailable")
        if status == "listed" and data.get("entry_status") == "unverified":
            return ("OpenPhish.eu", "Laporan belum terverifikasi", "Tercatat sebagai laporan. Hindari membuka tautan.")
        if status == "listed":
            details = "URL ditemukan dalam basis data openphish.eu."
            if data.get("target_brand"):
                details += " Target: " + data["target_brand"]
            if data.get("entry_status"):
                details += " | Status entri: " + data["entry_status"]
            return ("OpenPhish.eu", "Terdaftar sebagai phishing", details)
        if status == "not_listed":
            return ("OpenPhish.eu", "Tidak ditemukan", "Tidak terdaftar bukan berarti aman.")
        if status == "rate_limited":
            return ("OpenPhish.eu", "Batas API tercapai", "Coba kembali nanti.")
        return ("OpenPhish.eu", "Gagal diperiksa", "API tidak tersedia atau respons tidak dapat diverifikasi.")
    except Exception:
        return ("OpenPhish.eu", "Gagal diperiksa", "Pemeriksaan tidak dapat diselesaikan.")


def risk(results):
    statuses = [x[1].lower() for x in results]
    high_risk = {
        "terdeteksi berbahaya",
        "terdaftar sebagai phishing",
        "ancaman terdeteksi",
    }
    if any(status in high_risk for status in statuses):
        return "TINGGI", "Jangan buka tautan atau memasukkan data pribadi, password, maupun OTP."
    if any(("mencurigakan" in status or "belum terverifikasi" in status) for status in statuses):
        return "PERLU DIWASPADAI", "Jangan lanjutkan sebelum memverifikasi melalui kanal resmi."
    return "BELUM DAPAT DIPASTIKAN", "Tidak ditemukan deteksi bukan berarti URL aman. Verifikasi sumbernya."

tab1, tab2, tab3 = st.tabs(["📝 Deteksi Pesan", "🔗 Pemeriksaan URL", "ℹ️ Panduan"])

samples = {
    "Normal": "Besok ada kegiatan upacara di sekolah.",
    "Phishing": "Kirim kode OTP untuk verifikasi akun sekolah Anda sekarang.",
    "Scam": "Selamat Anda menang hadiah Rp5 juta, transfer biaya administrasi sekarang.",
    "Kosongkan": ""
}

def fill_sample(key):
    st.session_state["msg"] = samples[key]

with tab1:
    st.markdown("**Coba contoh pesan / Try a sample**")
    columns = st.columns(4)
    for col, key in zip(columns, samples):
        col.button(key, on_click=fill_sample, args=(key,))
    message = st.text_area("Masukkan pesan yang ingin dianalisis:",
        height=135, key="msg", max_chars=3000, placeholder="Tempelkan SMS, WhatsApp, atau email di sini.")
    if st.button("🔍 Analisis Pesan", type="primary"):
        if not message.strip():
            st.warning("Silakan masukkan pesan terlebih dahulu.")
        else:
            try:
                model = load_model()
                prediction = str(model.predict([message])[0]).lower()
                st.subheader("Hasil Analisis AI")
                if prediction == "phishing":
                    st.error("⚠️ Indikasi Phishing")
                    st.write("Pesan menyerupai upaya pencurian informasi atau kredensial.")
                    st.info("Jangan berikan password/OTP dan jangan buka tautan yang tidak tepercaya.")
                elif prediction == "scam":
                    st.error("🚨 Indikasi Penipuan Digital")
                    st.write("Pesan memiliki pola yang menyerupai penipuan digital.")
                    st.info("Verifikasi identitas pengirim. Jangan transfer sebelum memastikan kebenarannya.")
                else:
                    st.success("✅ Model mengklasifikasikan pesan sebagai normal")
                    st.write("Tetap waspada; hasil normal bukan jaminan pesan aman.")
                if hasattr(model, "predict_proba"):
                    probs = model.predict_proba([message])[0]
                    st.subheader("Skor Model")
                    for label, value in zip(model.classes_, probs):
                        st.write(f"{str(label).upper()}: {value:.1%}")
                        st.progress(float(value))
                    st.caption("Skor merupakan estimasi model, bukan probabilitas keamanan yang terkalibrasi.")
                urls = extract_urls(message)
                if urls:
                    st.info("Pesan memuat tautan. Tautan belum diperiksa.")
                    st.write("Salin tautan ke tab Pemeriksaan URL untuk pemeriksaan terpisah.")
            except FileNotFoundError:
                st.error("File ic_shield_model_v41_candidate.pkl tidak ditemukan. Letakkan di folder aplikasi.")
            except Exception as e:
                st.error("Model tidak dapat dijalankan.")

with tab2:
    st.markdown("Jangan periksa URL privat, tautan reset password, token login, atau URL rahasia.")
    url = st.text_input("Masukkan URL:", max_chars=2048, placeholder="https://contoh-domain.com")
    consent = st.checkbox("Saya mengizinkan URL ini dikirim ke layanan reputasi pihak ketiga (VirusTotal, Google Safe Browsing, OpenPhish.eu).", value=False)
    submit_vt = st.checkbox("Izinkan pengiriman URL yang belum dikenal ke VirusTotal untuk analisis (opsional)", value=False)
    if not (VT_KEY and GSB_KEY):
        st.info("Layanan tanpa konfigurasi API akan ditandai pada hasil. Deteksi pesan tetap berfungsi.")
    if st.button("🛡️ Periksa URL", type="primary"):
        if not url.strip():
            st.warning("Masukkan URL terlebih dahulu.")
        elif not consent:
            st.warning("Centang persetujuan pengiriman URL sebelum memeriksa.")
        else:
            valid, why = validate_url(url.strip())
            if not valid:
                st.error(why)
            else:
                with st.spinner("Memeriksa layanan reputasi..."):
                    results = [
                        vt_check(url.strip(), submit_vt),
                        gsb_check(url.strip()),
                        openphish_check(url.strip())
            ]
                st.subheader("Hasil pemeriksaan")
                for provider, status, detail in results:
                    with st.container(border=True):
                        st.markdown(f"**{provider}**")
                        st.write(status)
                        st.text(detail)
                level, advice = risk(results)
                if level == "TINGGI":
                    st.error("Risiko: " + level)
                elif level == "PERLU DIWASPADAI":
                    st.warning("Risiko: " + level)
                else:
                    st.info("Risiko: " + level)
                st.write(advice)
                st.caption("Layanan tidak tersedia/gagal atau tidak menemukan kecocokan bukan bukti URL aman.")

with tab3:
    st.markdown("""
    ### Cara menggunakan
    1. **Deteksi pesan:** tempelkan pesan, lalu pilih Analisis Pesan.
    2. **Pemeriksaan URL:** salin tautan tanpa membukanya, tempelkan, setujui pengiriman ke penyedia pihak ketiga, lalu pilih Periksa URL. OpenPhish.eu tidak memerlukan API key.
    3. **Tindak lanjut:** jangan membalas, membuka tautan, mengunduh lampiran, atau memberikan OTP/password.
    4. **Pelaporan:** konten mencurigakan dapat dilaporkan melalui [Aduan Konten Komdigi](https://aduankonten.id/).
    """)
st.divider()
st.caption("IC-Shield AI | Student Innovation Prototype | Hasil bersifat indikatif.")
st.caption("Almira Azalia Aflah")
