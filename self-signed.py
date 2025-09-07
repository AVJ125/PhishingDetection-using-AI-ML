import socket
import ssl

def is_self_signed_certificate(hostname, port=443):
    try:
        context = ssl.create_default_context()
        conn = context.wrap_socket(socket.socket(socket.AF_INET), server_hostname=hostname)
        conn.settimeout(10)  # Set a timeout for the connection
        conn.connect((hostname, port))
        ssl_info = conn.getpeercert()

        # Get the issuer and subject fields from the certificate
        issuer = ssl_info['issuer']
        subject = ssl_info['subject']

        # Check if the issuer and subject are identical
        if issuer == subject:
            return True
        else:
            return False
    except Exception as e:
        print("Error:", e)
        return False

if __name__ == "__main__":
    hostname = input("Enter the hostname (e.g., www.example.com): ")
    try:
        if is_self_signed_certificate(hostname):
            print("SSL certificate for", hostname, "is self-signed.")
        else:
            print("SSL certificate for", hostname, "is not self-signed.")
    except Exception as e:
        print("Error:", e)
