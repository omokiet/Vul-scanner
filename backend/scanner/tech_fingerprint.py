import requests
import logging
from bs4 import BeautifulSoup

logger = logging.getLogger("TechFingerprint")

def get_fingerprint(target):
    if not target.startswith("http"):
        target = "http://" + target
        
    technologies = set()
    
    try:
        response = requests.get(target, timeout=10, verify=False)
        
        # Headers check
        server = response.headers.get("Server", "").lower()
        if "nginx" in server: technologies.add("Nginx")
        elif "apache" in server: technologies.add("Apache")
        elif "iis" in server: technologies.add("Microsoft IIS")
        elif "cloudflare" in server: technologies.add("Cloudflare")
            
        x_powered = response.headers.get("X-Powered-By", "").lower()
        if "php" in x_powered: technologies.add("PHP")
        elif "asp.net" in x_powered: technologies.add("ASP.NET")
        elif "express" in x_powered: technologies.add("Express/Node.js")
            
        # Cookies check
        cookies = response.cookies.get_dict()
        if "PHPSESSID" in cookies: technologies.add("PHP")
        if "JSESSIONID" in cookies: technologies.add("Java (JSP/Tomcat)")
        if "csrftoken" in cookies: technologies.add("Django (Python)")
            
        # Body/HTML check
        soup = BeautifulSoup(response.text, 'html.parser')
        generator = soup.find('meta', attrs={'name': 'generator'})
        if generator and generator.get('content'):
            gen_content = generator.get('content').lower()
            if "wordpress" in gen_content: technologies.add("WordPress")
            elif "joomla" in gen_content: technologies.add("Joomla")
            elif "drupal" in gen_content: technologies.add("Drupal")
            elif "wix" in gen_content: technologies.add("Wix")
            
        # Common signs
        if 'wp-content' in response.text: technologies.add("WordPress")
        if '<div id="root">' in response.text or 'data-reactroot' in response.text: technologies.add("ReactJS")
        
        return {
            "technologies": list(technologies),
            "server_header": response.headers.get("Server", "Unknown")
        }
    except requests.exceptions.SSLError:
        return {"error": "Server từ chối kết nối SSL/TLS (Cấu hình chứng chỉ bị lỗi hoặc bị chặn)."}
    except Exception as e:
        return {"error": str(e)}
