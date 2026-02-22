import urllib.request
import os
import sys
host = os.environ.get('APP_HOST', '127.0.0.1')
port = os.environ.get('APP_PORT', '5000')
url = f'http://{host}:{port}/'
if len(sys.argv) > 1:
    url = sys.argv[1]
try:
    resp=urllib.request.urlopen(url,timeout=5)
    data=resp.read().decode('utf-8','replace')
    print('STATUS:',resp.getcode())
    print('LENGTH:',len(data))
    print('\n---START---')
    print(data[:2000])
    print('\n---END---')
except Exception as e:
    print('ERROR:',e)
