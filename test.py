import requests

# Define the login URL and credentials
url = 'https://practice.expandtesting.com/authenticate'  # Replace with the actual URL of the login form
data = {
    'username': 'practice',      # Username from the provided HTML
    'password': 'SuperSecretPassword!'
}

response = requests.post(url, data=data)
if 'You logged into a secure area!' in str(response.text):
    print(
        'true'
    )