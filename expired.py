import socket
import ssl
import datetime

def is_certificate_expired(hostname, port=443):
    try:
        context = ssl.create_default_context()
        conn = context.wrap_socket(socket.socket(socket.AF_INET), server_hostname=hostname)
        conn.settimeout(10)  # Set a timeout for the connection
        conn.connect((hostname, port))
        ssl_info = conn.getpeercert()

        # Get the 'notAfter' field from the certificate
        print(ssl_info)
        valid_until = datetime.datetime.strptime(ssl_info['notAfter'], "%b %d %H:%M:%S %Y %Z")
        print(valid_until)
        # Get the current date and time
        current_datetime = datetime.datetime.utcnow()

        # Check if the current date is after the certificate's expiry date
        if current_datetime > valid_until:
            return True
        else:
            return False
    except Exception as e:
        print("Error:", e)
        return False

if __name__ == "__main__":
    hostname = input("Enter the hostname (e.g., www.example.com): ")
    try:
        if is_certificate_expired(hostname):
            print("SSL certificate for", hostname, "has expired.")
        else:
            print("SSL certificate for", hostname, "is not expired.")
    except Exception as e:
        print("Error:", e)
