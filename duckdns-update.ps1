$domain = 'crashshop.duckdns.org'    # remplace
$token = 'b1a76f03-1d29-4608-ac90-7e8e4b4676c2' # remplace
Invoke-RestMethod "https://www.duckdns.org/update?domains=$domain&token=$token&ip="