import requests 
import cgi
import socket
import ssl




from flask import Flask, request, render_template, url_for
 
app = Flask(__name__)
 
@app.route("/")
def index():
    return render_template("checkssl.html")
 
@app.route("/urlform", methods=["POST"])
def bar():
    url = request.form["url"]
   
     

    def is_certificate_valid_for_website(hostname, port=443):
        try:
            context = ssl.create_default_context()
            conn = context.wrap_socket(socket.socket(socket.AF_INET), server_hostname=hostname)
            conn.settimeout(10)  
            conn.connect((hostname, port))
            ssl_info = conn.getpeercert()
            
            san_list = [entry[1] for entry in ssl_info['subjectAltName'] if entry[0].lower() == 'dns']

            if hostname == ssl_info['subject'][0][0] or hostname in san_list:
                return True
            else:
                return False
        except Exception as e:
            print("Error:", e)
            return False

    
   
    try:
        if is_certificate_valid_for_website(url):
            return ("SSL certificate is valid for "+ url + ".")
        else:
            return ("SSL certificate is not valid for "+ url + ".")
    except Exception as e:
        return ("Error:", e)
















    return url
 
if __name__ == "__main__":
    app.run(debug=True)