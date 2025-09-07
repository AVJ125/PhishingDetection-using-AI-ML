
from urllib.parse import urlparse,urlencode
import ipaddress
import re
import whois

def havingIP(url):
  try:
    ipaddress.ip_address(url)
    ip = 1
    print("IP is present in URL")
  except:
    ip = 0
    print("IP is not present in URL")

  return ip


def haveAtSign(url):
  if "@" in url:
    at = 1    
    print("There is  @ in URL")


  else:
    at = 0  
    print("There is no @ in URL")

  return at


def getLength(url):
  if len(url) < 54:
    length = 0   
    print("URL length is smaller than 54")

  else:
    length = 1        
    print("URL length is larger than 54")

  return length


def getDepth(url):
  s = urlparse(url).path.split('/')
  depth = 0
  for j in range(len(s)):
    if len(s[j]) != 0:
      depth = depth+1
  print(f"These are the number of paths in URL {depth}")

  return depth

def redirection(url):
  pos = url.rfind('//')
  if pos > 6:
    if pos > 7:

      print("// is present after the protocol")
      return 1

    else:
      return 0
  else:
    return 0

def httpDomain(url):
  domain = urlparse(url).netloc
 
  if 'https' in domain:
    print("https in domain")
    
    return 1
  
  else:
   

    return 0

shortening_services = r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|" \
                      r"yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|" \
                      r"short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|" \
                      r"doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|t\.co|lnkd\.in|db\.tt|" \
                      r"qr\.ae|adf\.ly|goo\.gl|bitly\.com|cur\.lv|tinyurl\.com|ow\.ly|bit\.ly|ity\.im|q\.gs|is\.gd|" \
                      r"po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|x\.co|" \
                      r"prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|" \
                      r"tr\.im|link\.zip\.net"

def tinyURL(url):
    match=re.search(shortening_services,url)
    if match:
        print("tinyrul matches")
        
        return 1
    else:
        print("tiny URL not found")
        
        return 0

def prefixSuffix(url):
    if '-' in urlparse(url).netloc:
        print("- found in URL")
        
        return 1          
    else:
        return 0          


import re
from bs4 import BeautifulSoup

import urllib
import urllib.request
from datetime import datetime


def web_traffic(url):
 
  rank=1
  if rank <100000:
    return 0
  else:
    return 1


def domainAge(domain_name):
  
  creation_date = int(domain_name.creation_date[0].year)
  expiration_date = int(domain_name.expiration_date[0].year)
  age=abs(creation_date-expiration_date)
  print(f"THE CREATION AND EXPIRATION ARE {age}")
  if age>=1:
    print("returning 0")
    return 0
  else:
    return 1


def domainEnd(domain_name):
  expiration_date = int(domain_name.expiration_date[0].year)
  print(expiration_date)
  today = int(datetime.now().year)
  exp=abs(expiration_date-today)
  print(exp)

  if exp>1:
    return 0
  else:
    return 1

import requests


def iframe(response):
  if response == "":
      return 1
  else:
      if re.findall(r"[<iframe>|<frameBorder>]", response.text):
          return 0
      else:
          return 1

def mouseOver(response): 
  if response == "" :
    return 1
  else:
    if re.findall("<script>.+onmouseover.+</script>", response.text):
      return 1
    else:
      return 0

def rightClick(response):
  if response == "":
    return 1
  else:
    if re.findall(r"event.button ?== ?2", response.text):
      return 1
    else:
      return 0


def forwarding(response):
  if response == "":
    return 1
  else:
    if  len(response.history)==0:
      return 1
    elif  len(response.history) <= 2:
      return 0
    else:
      return 1

def featureExtraction(url):

  features = []
  features.append(havingIP(url))
  features.append(haveAtSign(url))
  features.append(getLength(url))
  features.append(getDepth(url))
  features.append(redirection(url))
  features.append(httpDomain(url))
  features.append(tinyURL(url))
  features.append(prefixSuffix(url))
  
  dns = 0
  try:
    domain_name = whois.whois(urlparse(url).netloc)
    print(domain_name)
  except:
    print("1 is getting appended in dns")
    dns = 1

  features.append(dns)
  features.append(web_traffic(url))
  features.append(1 if dns == 1 else domainAge(domain_name))
  features.append(1 if dns == 1 else domainEnd(domain_name))
  
  try:
    response = requests.get(url)
    print(response.history)
  except:
    response = ""
    

  features.append(iframe(response))
  features.append(mouseOver(response))
  features.append(rightClick(response))
  features.append(forwarding(response))
  print(features)
  return features


Ipaddress="https://graphicriver.net"
print(featureExtraction(Ipaddress))

