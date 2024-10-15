# Login Hunter
#### Video Demo:  <URL HERE>
#### Description:
NOTE: To use this program you must have a censys account, and your API ID and the API Secret must be configured with the system.

The Python program I’ve developed revolves around identifying servers that have specific vulnerabilities, services, or software using the Censys API. My goal is to automate the process of finding exposed login pages and perform brute-force attacks to uncover weak login credentials. This program is designed to streamline the detection of vulnerable systems by identifying alive IP addresses and then systematically attempting to log in using combinations of usernames and passwords. Here’s a more in-depth description of each key element in my code:

1. Initialization of the Censys API Client
The program begins by setting up a connection to the Censys Search API. This API allows me to search for servers and IP addresses based on various parameters like software product, vendor, region, and specific vulnerabilities. The function initialize_client takes care of this by handling any exceptions that may arise during the client setup. If the initialization is successful, I can query Censys for specific hosts; otherwise, the program will terminate early with an error message.

2. Querying the Censys API
The next critical function is query, which allows me to search the Censys database for hosts based on multiple optional filters such as service name, country code, vendor, and specific CVEs (Common Vulnerabilities and Exposures). The search query is constructed dynamically, based on what I want to focus on in the current run of the program. This flexibility enables me to tweak the parameters and focus on a particular type of software vulnerability or service. It’s especially useful for targeted security testing or researching specific threat landscapes.

3. Saving Results to Excel
Once I gather the results, I need to ensure that they are stored in a user-friendly format. My program saves both alive and vulnerable IPs into separate Excel files using the save_to_excel function. By using pandas, I can easily convert my data into Excel format. This feature is crucial because it allows me to review the results later, share them with others, or use them for further analysis. Two files are saved 'alive_ips.xlsx' and 'vulnerable_ips.xlsx'.

4. Checking for Alive IPs
A key part of my workflow is identifying which IPs are alive and reachable. The function check_alive_ips achieves this by sending HTTP GET requests to each IP address. I implemented multithreading here to speed up the process since checking each IP sequentially would take much longer. Alive IPs are stored in a list, which I can then use in later stages to perform more targeted attacks.

The use of threading here helps me to handle large lists of IPs efficiently by performing multiple checks concurrently. This is essential when dealing with hundreds or even thousands of IP addresses, and I use a lock to ensure that concurrent threads can append alive IPs to the shared list without any conflicts.

5. Brute-Force Login Attacks
The heart of my program lies in its ability to automate brute-force login attempts on identified IPs. The function brute_force_login handles this, where I pass a list of IPs, a set of known login paths (e.g., /login, /signin), and a set of username and password combinations.

Using Selenium WebDriver, I automate the process of navigating to login pages, filling out login forms, and attempting various credentials. The script keeps track of successful login attempts, which are stored in a list along with the corresponding IP, username, and password. This functionality is particularly useful when I need to test the security of multiple exposed login forms at scale.

The challenge of identifying login forms on different web pages is handled by my program using a set of common username and password field names (e.g., username, password). These fields vary across different websites, so I have a long list of possible values that Selenium tries until it finds a match. Once successful, the program can submit the form and check if the login was successful by looking for common indicators such as a redirected URL to a dashboard or admin page. I have two sets of files in this folder, one set is with much greater number of common usernames and passwords, and the other has a shorter list, for easier testing.

6. Threading for Efficiency
Multithreading is a core feature of my program to enhance its efficiency. Not only do I use threading to check if IPs are alive, but I also employ it when performing brute-force login attempts. Each username/password combination is attempted in parallel, drastically reducing the time required to brute-force a login form across many IP addresses.

To ensure the program doesn't waste resources once a valid login is found, I use a stop_event to halt further attempts on an IP once a successful login has been detected. This ensures the program is optimized to stop when it's no longer necessary to brute-force other credentials.

7. Customization through User Input
Before the main process begins, my program asks for user input through the take_input function. This allows me to specify parameters such as the software product, vendor, service name, region, and label. I also provide flexibility by allowing users to specify which username and password files to use for the brute-force attack. This user-driven customization allows the program to be adapted to various scenarios and specific use cases.