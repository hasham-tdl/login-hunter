from selenium import webdriver
from selenium.webdriver.common.by import By
from time import sleep  

# Create a new Firefox WebDriver instance
browser = webdriver.Chrome()

# Open the Firefox browser (already done)

# Visit the specified webpage
url = "https://practicetestautomation.com/practice-test-login/"
browser.get(url)

# Input the username and password by Name attribute
username_input = browser.find_element(By.NAME, 'username')
password_input = browser.find_element(By.NAME, 'password')

# Input your username and password here
username_input.send_keys('<email-username>')
password_input.send_keys('<password>')

# Locate and click the "Log in" button by NAME attribute
login_button = browser.find_element(By.NAME, 'login')
login_button.click()

sleep(5)
