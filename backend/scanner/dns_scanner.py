import dns.resolver
import logging

logger = logging.getLogger("DNSScanner")

def check_dns(domain):
    domain = str(domain).strip().replace("http://", "").replace("https://", "").split('/')[0]
    
    results = {
        "spf_record": None,
        "dmarc_record": None,
        "vulnerabilities": []
    }
    
    # Check SPF
    try:
        answers = dns.resolver.resolve(domain, 'TXT')
        for rdata in answers:
            txt = rdata.to_text().strip('"')
            if txt.startswith("v=spf1"):
                results["spf_record"] = txt
                break
    except Exception:
        pass

    if not results["spf_record"]:
        results["vulnerabilities"].append("Thiếu bản ghi SPF (Nguy cơ bị giả mạo Email - Spoofing).")
        
    # Check DMARC
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", 'TXT')
        for rdata in answers:
            txt = rdata.to_text().strip('"')
            if txt.startswith("v=DMARC1"):
                results["dmarc_record"] = txt
                break
    except Exception:
        pass

    if not results["dmarc_record"]:
        results["vulnerabilities"].append("Thiếu bản ghi DMARC (Rủi ro Phishing cao).")
        
    return results
