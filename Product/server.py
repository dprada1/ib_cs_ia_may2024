'''
This is the official server program for the UAS Subbing System.
'''

import datetime
import logging
import os
import socket
import sqlite3
import threading
import sys
import calendar
import getpass
import pickle
import string

import argon2
import rsa
from cryptography.fernet import Fernet


# PRE-DEFINED CONSTANTS (can change if you want to)
CONFIG = {
    'db_filename': 'subbing_system.db',
    'admin_username': 'admin',
    'admin_password': 'admin',  # Default password
    'attendance_filename': 'teachers.txt',
    'classes_filename': 'classes.txt',
    'teacherdata_filename': 'teacherdata.txt',
    'server_socket_addr': ('localhost', 44506),
    'server_log_filename' : 'server_log.log',
    'analytics_log_filename' : 'analytics_log.log',
    'suspicious_activity_log_filename' : 'suspicious_activity.log',
    'banned_IPs_filename' : 'banned_IPs.txt',
    'max_login_attempts' : 5,
    'max_login_attempts_before_ban' : 10
}

# LIST OF COMMANDS
LIST_OF_COMMANDS = (
'''LIST OF COMMANDS:
    Essential:
        'help': Displays list of commands
        'clear': Clears terminal
        'start': Starts server
        'terminate': Terminates the server
        'exit': Exits program

    Database Manipulation:
        'change admin pwd': Changes admin password
        'reset teacherdata': Resets teacherdata to default settings

    Miscellaneous:
        'view server log': Displays server log
        'reset server log': Resets server log file
        'view suspicious activity': Displays suspicious activity log
        'reset suspicious activity': Resets suspicious activity log
        'view banned ips': Displays banned IP's
        'ban <IP>': Bans a certain IP
        'unban <IP>': Unbans a certain IP'''
)


# SERVER LOGGER

# Logging configuration
logging.basicConfig(level=logging.INFO, filename=CONFIG['server_log_filename'],
                    filemode='a',
                    format='%(asctime)s - %(levelname)s - %(message)s',
                    datefmt='%b %#e, %Y @ %T')

server_logger = logging.getLogger(__name__)

# Adds a StreamHandler to print log messages to the console
console_handler = logging.StreamHandler(sys.stdout)
console_handler.setLevel(logging.INFO)
formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s',
                              datefmt='%b %#e, %Y @ %T')
console_handler.setFormatter(formatter)
server_logger.addHandler(console_handler)


# ANALYTICS LOGGER

analytics_logger = logging.getLogger('analytics_logger')
analytics_logger.setLevel(logging.INFO)

# Creates a formatter for the analytics log
analytics_formatter = logging.Formatter('%(asctime)s: %(message)s',
                                        datefmt='%b %#e, %Y')

# Creates a handler for the analytics log
analytics_handler = logging.FileHandler(CONFIG['analytics_log_filename'])
analytics_handler.setLevel(logging.INFO)
analytics_handler.setFormatter(analytics_formatter)

# Adds the handler to the analytics logger
analytics_logger.addHandler(analytics_handler)


# SUSPICIOUS ACTIVITY LOGGER
suspicous_acitivity_logger = logging.getLogger('suspicious_activity')
suspicous_acitivity_logger.setLevel(logging.WARNING)

suspicous_acitivity_handler = logging.FileHandler(
    CONFIG['suspicious_activity_log_filename'])

suspicous_acitivity_formatter = logging.Formatter(
    '%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%b %#e, %Y @ %T')

suspicous_acitivity_handler.setFormatter(suspicous_acitivity_formatter)
suspicous_acitivity_logger.addHandler(suspicous_acitivity_handler)


# Create a set to store banned IP addresses
banned_ips = set()


# DATABASE SETUP FUNCTIONS
def setup_database() -> None:
    '''
    This function is in charge of setting up the entire database.
    '''
    database = sqlite3.connect(CONFIG['db_filename'])
    cursor = database.cursor()

    # USERDATA TABLE SETUP
    cursor.execute('''CREATE TABLE IF NOT EXISTS userdata (
                   username VARCHAR(255) NOT NULL,
                   password VARCHAR(255) NOT NULL);''')

    cursor.execute('SELECT * FROM userdata WHERE username = ?',
                   (CONFIG['admin_username'],))

    admin_exists = cursor.fetchone()

    if not admin_exists:
        print(f'{CONFIG["db_filename"]} has not been created. ' \
                'To set it up, create a new admin password. ' \
                '(This can be changed later)')

        while True:
            new_admin_pwd = getpass.getpass('ENTER NEW ADMIN PASSWORD: ')

            # Ensures password is strong
            if len(new_admin_pwd) < 8:
                print('Password must be at least 8 characters in length.')
                continue

            if not any(char.isdigit() for char in new_admin_pwd):
                print('Password must contain at least one number.')
                continue

            if not any(char.islower() for char in new_admin_pwd):
                print('Password must contain at least one lowercase letter.')
                continue

            if not any(char.isupper() for char in new_admin_pwd):
                print('Password must contain at least one uppercase letter.')
                continue

            if not any(char in string.punctuation for char in new_admin_pwd):
                print('Password must contain at least one special character.')
                continue

            # Hash the password
            argon2_hasher = argon2.PasswordHasher()
            hashed_password = argon2_hasher.hash(new_admin_pwd)

            # Overwrites default password with new one in the CONFIG
            CONFIG['admin_password'] = hashed_password

            cursor.execute('INSERT INTO userdata (username, password)' \
                        'VALUES (?, ?)',
                        (CONFIG['admin_username'], CONFIG['admin_password']))

            database.commit()
            print('Admin\'s password has been created successfully!')
            break


    # ATTENDANCE TABLE SETUP
    cursor.execute('''CREATE TABLE IF NOT EXISTS attendance (
                   full_name VARCHAR(255) NOT NULL)''')

    cursor.execute('SELECT * FROM attendance')

    attendance_exists = cursor.fetchall()

    if not attendance_exists:
        import_attendance(cursor)

        database.commit()
        print(f'Saved changes to {CONFIG["db_filename"]}...')


    # CLASSES TABLE SETUP
    cursor.execute('''CREATE TABLE IF NOT EXISTS classes (
                   class_name VARCHAR(255) NOT NULL,
                   department VARCHAR(255) NOT NULL)''')

    cursor.execute('SELECT * FROM classes')

    classes_exist = cursor.fetchall()

    if not classes_exist:
        import_classes(cursor)

        database.commit()
        print(f'Saved changes to {CONFIG["db_filename"]}...')


    # TEACHERDATA TABLE SETUP
    cursor.execute('''CREATE TABLE IF NOT EXISTS teacherdata (
                       teacher_ID INTEGER PRIMARY KEY,
                       full_name VARCHAR(255) NOT NULL,
                       period_1A INTEGER NOT NULL,
                       period_2A INTEGER NOT NULL,
                       period_3A INTEGER NOT NULL,
                       period_4A INTEGER NOT NULL,
                       period_1B INTEGER NOT NULL,
                       period_2B INTEGER NOT NULL,
                       period_3B INTEGER NOT NULL,
                       period_4B INTEGER NOT NULL,
                       department VARCHAR(255) NOT NULL,
                       subbings_done INTEGER NOT NULL,
                       absences INTEGER NOT NULL)''')

    cursor.execute('SELECT * FROM teacherdata')
    teacherdata_exists = cursor.fetchall()

    if not teacherdata_exists:
        import_teacherdata(cursor)

        database.commit()
        print(f'Saved changes to {CONFIG["db_filename"]}...')

    database.close()

def import_attendance(cursor) -> None:
    '''
    This function is in charge of importing the attendance (list of classes)
    from a .txt file into the database.
    '''
    # Find if "teachers.txt" exists in the current directory
    attendance_file_exists = os.path.exists(CONFIG['attendance_filename'])

    def insert_attendance_into_db(attendance_filepath: str) -> None:
        attendance = []

        # Reads the attendance file
        with open(attendance_filepath, 'r', encoding='utf-8') as file:
            for line in file:
                attendance.append(line[:len(line) - 1])

        # Inserts every teacher's full name into the database
        for full_name in attendance:
            cursor.execute('INSERT INTO attendance (full_name) VALUES (?)',
                           (full_name,))

    if attendance_file_exists:
        choice = input(f'{CONFIG["attendance_filename"]} has been found! ' \
                       'Do you want to import this file or choose another ' \
                       'directory? (y/n): ')

        if choice.lower() == 'y':
            insert_attendance_into_db(CONFIG['attendance_filename'])
            return
    else:
        print(f'{CONFIG["attendance_filename"]} could not be found. ' \
              'Please enter the file path for the teacher attendance.')

    while True:
        attendance_filepath = input('Enter file path: ')

        if os.path.exists(attendance_filepath):
            insert_attendance_into_db(attendance_filepath)
            return

        print(f'{attendance_filepath} could not be found. Please try again.')

def import_classes(cursor) -> None:
    '''
    This function takes care of the process of importing the classes into the
    database.
    '''
    # Find if "classes.txt" exists in the current directory
    classes_file_exists = os.path.exists(CONFIG['classes_filename'])

    def insert_classes_into_db(classes_filepath: str) -> None:
        classes = []
        departments = []

        # Reads the attendance file
        with open(classes_filepath, 'r') as file:
            for line in file:
                # Skips comments
                if line[0] == '#':
                    continue

                line = line.split(', ')

                classes.append(line[0])

                # Appends second item and removes the "\n" at the end
                departments.append(line[1][:len(line[1]) - 1])

        # Inserts attendance into database
        for index, class_ in enumerate(classes):
            cursor.execute('INSERT INTO classes (class_name, department)' \
                           'VALUES (?, ?)',
                           (class_, departments[index]))

    if classes_file_exists:
        choice = input(f'{CONFIG["classes_filename"]} has been found! ' \
                       'Do you want to import this file or choose another ' \
                       'directory? (y/n): ')

        if choice.lower() == 'y':
            insert_classes_into_db(CONFIG['classes_filename'])
            return
    else:
        print(f'{CONFIG["classes_filename"]} could not be found. ' \
              'Please enter the file path for the classes.')

    while True:
        classes_filepath = input('Enter file path: ')

        if os.path.exists(classes_filepath):
            insert_classes_into_db(classes_filepath)
            return

        print(f'{classes_filepath} could not be found. Please try again.')

def import_teacherdata(cursor) -> None:
    '''
    This function is in charge of importing the teacher data from a .txt file
    into the database.
    '''
    teacherdata_file_exists = os.path.exists(CONFIG['teacherdata_filename'])

    def insert_teacherdata_into_db(teacherdata_filepath: str) -> None:
        with open(teacherdata_filepath, 'r', encoding='utf-8') as file:
            for line in file:
                # If it's a comment, skip it
                if line[0] == '#':
                    continue

                teacher_data = line.strip('\n').split(', ')

                # Inserts teacherdata into the database
                cursor.execute('''INSERT INTO teacherdata (
                        teacher_ID,
                        full_name,
                        period_1A,
                        period_2A,
                        period_3A,
                        period_4A,
                        period_1B,
                        period_2B,
                        period_3B,
                        period_4B,
                        department,
                        subbings_done, absences)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                        tuple(teacher_data))

    if teacherdata_file_exists:
        choice = input(f'{CONFIG["teacherdata_filename"]} has been found! ' \
                       'Do you want to import this file or choose another ' \
                        'directory? (y/n): ')

        if choice == 'y':
            insert_teacherdata_into_db(CONFIG['teacherdata_filename'])
            return
    else:
        print(f'{CONFIG["teacherdata_filename"]} could not be found. ' \
              'Please enter the file path for the teacher data.')

    while True:
        teacherdata_filepath = input('Enter file path: ')

        if os.path.exists(teacherdata_filepath):
            insert_teacherdata_into_db(teacherdata_filepath)
            return
        else:
            print(f'{teacherdata_filepath} could not be found. ' \
                  'Please try again.')

def reset_teacherdata():
    database = sqlite3.connect(CONFIG['db_filename'])
    cursor = database.cursor()

    cursor.execute('UPDATE teacherdata SET absences = 0')
    cursor.execute('UPDATE teacherdata SET subbings_done = 0')

    print('\'subbings_done\' and \'absences\' in \'teacherdata\' have been ' \
          'successfully resetted to 0.')

    database.commit()
    database.close()

    print(f'Saved changes to {CONFIG["db_filename"]}...')


# SUBBING ALGORITHM (This is the money maker)
def who_subs(class_info: tuple, period: str) -> list:
    database = sqlite3.connect(CONFIG['db_filename'])
    cursor = database.cursor()

    cursor.execute('SELECT * FROM teacherdata')
    data = cursor.fetchall()

    database.commit()
    database.close()

    periods = ['1A', '2A', '3A', '4A', '1B', '2B', '3B', '4B']
    period_index = periods.index(period)

    class_department = class_info[1]

    teachers = []

    for teacher_data in data:
        teacher_period_availability = teacher_data[period_index + 2]
        teacher_name = teacher_data[1]

        subbings_done = int(teacher_data[-2])
        absences = int(teacher_data[-1])

        slack = subbings_done - absences

        department = teacher_data[-3]

        # Skips counselors and unavailable teachers
        # 1 = teaching class
        # 4 = absent that period (part-time)
        if department == 'Counselor' or teacher_period_availability == 1 \
            or teacher_period_availability == 4:
            continue

        teachers.append((teacher_name,
                         teacher_period_availability,
                         slack,
                         department))

    # Sorts list based on the teacher availability, slack, and department
    # low availability, low slack, and coinciding department = best option
    teachers = sorted(teachers,
                      key=lambda x: (x[1], x[2], x[3] \
                                     != class_department, x[3]))

    teacher_recommendations = []

    # creates a list of JUST the names of the teachers
    # it doesn't include the period availability, slack, nor the department.
    teacher_recommendations.extend(teacher[0] for teacher in teachers)

    return teacher_recommendations


# This function handles every individual client.
def handle_client(client, client_address: str) -> None:
    '''
    Establishing end-to-end encryption

    The goal here is to use Asymmetric encryption to prevent Man In The
    Middle Attacks (MITM), so that no one in the school network can eavesdrop
    the username and password, and also protect the packets being sent.

    1. Use RSA module for asymmetric encryption for secure transmission of
    login details.
    
    2. Use fernet for symmetric encryption for handling everything else after
    login.
    
    This is because RSA encryption is slow, which is what we want when
    dealing with usernames and passwords, but not for transferring large
    amounts of data quickly.
    
    Thus, fernet is much faster and a better option post-login.
    '''

    # PERFORM KEY EXCHANGE
    # Generate new RSA keys (for slow but secure transfer of data)
    server_logger.info(f'Generating new RSA keys for connection with ' \
                       f'{client_address}...')
    public_key, private_key = rsa.newkeys(1024)
    server_logger.info(f'RSA keys for connection with {client_address} ' \
                       'have been generated successfully!')

    # Send public key to client
    client.send(public_key.save_pkcs1())
    server_logger.info(f'Sent public key to {client_address}')

    # Receive client's public key
    client_public_key = rsa.PublicKey.load_pkcs1(client.recv(1024))
    server_logger.info(f'Received public key from {client_address} ' \
                       'successfully!')

    # Generate symmetric key (this is going to be shared with the client)
    server_logger.info(f'Generating new AES key for connection with ' \
                       f'{client_address}')
    aes_key = Fernet.generate_key()
    server_logger.info(f'AES key for connection with {client_address} has ' \
                       'been generated successfully!')
    cipher = Fernet(aes_key)

    # Send symmetric key (for faster transfer of large data)
    encrypted_aes_key = rsa.encrypt(aes_key, client_public_key)
    client.send(encrypted_aes_key)
    server_logger.info(f'Sent AES key to {client_address}')

    '''
    This section of the code is post-E2EE
    
    From here onwards, the actual code the login and subbing system starts to
    take place.

    Keep in mind that every time a message is sent, it MUST be encrypted with
    the symmetric key.
    '''
    login_attempts = 1

    # Runs a security check on the client.
    # Check if the banned IP list file exists
    banned_ips_file_exists = os.path.exists(CONFIG['banned_IPs_filename'])

    # If the IP ban list doesn't exist, create it.
    if not banned_ips_file_exists:
        with open(CONFIG['banned_IPs_filename'], 'w'):
            pass

    # Open the IP ban list and read the content
    with open(CONFIG['banned_IPs_filename'], 'r', encoding='utf-8') as file:
        banned_ips_list = file.read()

    # Checks if the client's IP is banned.
    if client_address[0] in banned_ips_list:
        # If so, then notify them that they're banned.
        status = '!banned'
        client.send(rsa.encrypt(status.encode('utf-8'), client_public_key))

        # Log the information.
        server_logger.warning(
            f'{client_address} is banned and attempted to log in.')

        suspicous_acitivity_logger.warning(
            f'{client_address} is banned and attempted to log in.')

        # Close the connection.
        client.close()
        return

    status = 'OK'

    client.send(rsa.encrypt(status.encode('utf-8'), client_public_key))

    server_logger.info(
                (f'Login details from {client_address} have been requested'))

    # LOGIN SYSTEM
    while True:
        try:
            # Check if the IP should be banned
            if login_attempts > CONFIG['max_login_attempts_before_ban']:
                banned_ips.add(client_address[0])  # Ban the IP address

                with open(CONFIG['banned_IPs_filename'],
                            'a',
                            encoding='utf-8') as f:
                    f.write(f'{client_address[0]}\n')

                # Notify the client that they're banned.
                response_message = ('!login_unsuccessful', '!banned')
                client.send(rsa.encrypt(pickle.dumps(response_message),
                                        client_public_key))

                # Log the information.
                server_logger.warning(f'{client_address} has been banned '\
                                        'for suspicious activity.')
                suspicous_acitivity_logger.warning(
                    f'{client_address} ' \
                    'has been banned for suspicious activity.')

                # Close the connection.
                client.close()
                return

            if login_attempts >= CONFIG['max_login_attempts']:
                suspicous_acitivity_logger.warning(
                    (f'{client_address} has failed to log in ' \
                     f'{login_attempts - 1} times.'))

                server_logger.warning(
                    f'{client_address} has failed to log in ' \
                    f'{login_attempts - 1} times.')

            # Receives username and password from client
            username = rsa.decrypt(
                client.recv(1024), private_key).decode('utf-8')
            password = rsa.decrypt(
                client.recv(2048), private_key).decode('utf-8')

            # Open the database and validate the username and password
            database = sqlite3.connect(CONFIG['db_filename'])
            cursor = database.cursor()

            cursor.execute('SELECT password FROM userdata')
            stored_password = cursor.fetchone()[0]

            cursor.execute('SELECT * FROM userdata WHERE username = ?',
                           (username,))
            user_data = cursor.fetchone()

            database.close()

            # If the username doesn't exist, jump to the next iteration.
            if not user_data:
                response_message = ('!login_unsuccessful_username', 'OK')

                client.send(rsa.encrypt(pickle.dumps(response_message),
                                        client_public_key))

                server_logger.info(f'{client_address} failed to log in. ' \
                                   '(Incorrect username)')

                # Increase login counter
                login_attempts += 1
                continue

            argon2_hasher = argon2.PasswordHasher()
            stored_password = user_data[1]

            # Verify the hashed password with the stored hashed password
            try:
                if argon2_hasher.verify(stored_password, password):
                    response_message = ('!login_successful', 'OK')

                    client.send(rsa.encrypt(pickle.dumps(response_message),
                                            client_public_key))

                    server_logger.info(
                        f'{client_address} has logged in successfully!')
                break

            except argon2.exceptions.VerifyMismatchError:
                response_message = ('!login_unsuccessful_password', 'OK')

                client.send(rsa.encrypt(pickle.dumps(response_message),
                                        client_public_key))

                server_logger.info(f'{client_address} failed to log in. ' \
                                   '(Incorrect password)')

            # Increase login counter
            login_attempts += 1

        except (ConnectionResetError, ConnectionAbortedError):
            client.close()
            return

        except Exception as e:
            client.close()
            server_logger.exception(e)
            return

    # SUBBING SYSTEM
    while True:
        try:
            request = cipher.decrypt(client.recv(2048)).decode('utf-8')
            server_logger.info(f'{client_address}: {request}')

            if request == '!attendance':
                database = sqlite3.connect(CONFIG['db_filename'])
                cursor = database.cursor()

                cursor.execute('SELECT * FROM attendance')

                attendance = cursor.fetchall()

                database.commit()
                database.close()

                attendance = [name[0] for name in attendance]

                attendance = cipher.encrypt(pickle.dumps(attendance))
                size_of_attendance = sys.getsizeof(attendance)

                # Notifies user of the size file to prevent a buffer overflow
                client.send(cipher.encrypt(pickle.dumps(size_of_attendance)))

                # Send client attendance
                client.send(attendance)

                server_logger.info(f'Sent attendance to {client_address} ' \
                                   'successfully!')
            elif request == '!submit_attendance':
                ABSENT_TEACHERS = pickle.loads(
                    cipher.decrypt(client.recv(2048)))

                database = sqlite3.connect(CONFIG['db_filename'])
                cursor = database.cursor()

                # Increases the "absences" column by 1 for every absent teacher
                for teacher_name in ABSENT_TEACHERS:
                    teacher_name = teacher_name.encode('utf-8')
                    teacher_name = teacher_name.decode('latin-1')

                    cursor.execute('''UPDATE teacherdata
                                   SET absences = absences + 1
                                   WHERE full_name = ?''', (teacher_name,))

                database.commit()
                database.close()

                server_logger.info(
                    (f'Attendance has been updated in {CONFIG["db_filename"]}'\
                     ' successfully!'))
            elif request == '!classes':
                database = sqlite3.connect(CONFIG['db_filename'])
                cursor = database.cursor()

                cursor.execute('SELECT class_name FROM classes')
                classes = cursor.fetchall()

                database.commit()
                database.close()

                classes = [class_[0].encode('latin-1').decode('utf-8') \
                           for class_ in classes]

                classes = cipher.encrypt(pickle.dumps(classes))
                size_of_classes = sys.getsizeof(classes)

                # Sends classes size to prevent buffer overflow
                client.send(cipher.encrypt(pickle.dumps(size_of_classes)))

                # Send classes to client
                client.send(classes)

                server_logger.info(
                    (f'Sent classes to {client_address} successfully!'))
            elif request == '!who_subs':
                who_subs_data = pickle.loads(
                    cipher.decrypt(client.recv(2048)))

                PERIODS = ['1A', '2A', '3A', '4A', '1B', '2B', '3B', '4B']

                database = sqlite3.connect(CONFIG['db_filename'])
                cursor = database.cursor()

                cursor.execute('SELECT * FROM classes')
                class_department_mapping = cursor.fetchall()

                database.commit()
                database.close()

                # Creates a dictionary that relates a class' name
                # and its department
                class_department_dict = {}

                for class_info in class_department_mapping:
                    if class_info:
                        class_name, department = class_info
                        class_department_dict[class_name] = department

                who_subs_output = []

                for index, period in enumerate(who_subs_data):
                    for class_ in period:
                        department = class_department_dict.get(class_,
                                                               'Unknown')

                        who_subs_output.append(who_subs((class_, department),
                                                        PERIODS[index]))

                client.send(cipher.encrypt(pickle.dumps(who_subs_output)))

                server_logger.info(
                    (f'Sent who subs to {client_address} successfully'))
            elif request == '!default_teacher':
                database = sqlite3.connect(CONFIG['db_filename'])
                cursor = database.cursor()

                cursor.execute('SELECT full_name FROM teacherdata WHERE \
                               department = ?', ('Substitute',))

                default_teacher = cursor.fetchone()[0]

                client.send(cipher.encrypt(default_teacher.encode('utf-8')))

                server_logger.info(f'Sent default teacher to {client_address}')
            elif request == '!submit_who_subs':
                teachers = pickle.loads(cipher.decrypt(client.recv(2048)))

                database = sqlite3.connect(CONFIG['db_filename'])
                cursor = database.cursor()

                for teacher in teachers:
                    teacher = teacher.encode('utf-8').decode('latin-1')

                    cursor.execute('UPDATE teacherdata SET \
                                   subbings_done = subbings_done + 1 \
                                   WHERE full_name = ?',
                                   (teacher,))

                database.commit()
                database.close()

                server_logger.info(f'Teacherdata has been updated in ' \
                                   f'{CONFIG["db_filename"]} successfully')
            elif request == '!send_current_analytics':
                day_of_the_month = datetime.date.today().strftime('%d')
                current_year = int(datetime.date.today().strftime('%Y'))
                current_month = int(datetime.date.today().strftime('%m'))

                current_date = datetime.date.today().strftime('%b %e, %Y')

                last_day_of_the_month = str(calendar.monthrange(current_year,
                                                                current_month))

                is_last_day_of_the_month = False

                with open(CONFIG['analytics_log_filename'], 'r') \
                        as analytics_log_file:
                    log_content = analytics_log_file.read()

                analytics_data_exists = True

                # If the analytics log is empty (it will be when setting up
                # the server for the first time), notify the client that it's
                # empty.
                if log_content.strip() == '':
                    analytics_data_exists = False

                client.send(
                    cipher.encrypt(pickle.dumps(analytics_data_exists)))

                if day_of_the_month == last_day_of_the_month \
                        and current_date not in log_content:
                    is_last_day_of_the_month = True

                    database = sqlite3.connect(CONFIG['db_filename'])
                    cursor = database.cursor()

                    cursor.execute('SELECT * FROM teacherdata')
                    teacher_data = cursor.fetchall()

                    string = ''

                    for teacher in teacher_data:
                        full_name = teacher[1]
                        subbings_done = teacher[-2]
                        absences = teacher[-1]

                        slack = subbings_done - absences

                        string += f'{full_name}, ' \
                                    f'{subbings_done}, ' \
                                    f'{absences}, ' \
                                    f'{slack}; '

                    # logs new analytics data for the current month
                    analytics_logger.info(f'{string}')

                # Send analytics log file data to client
                # (even if it's not the last day of the month)
                with open(CONFIG['analytics_log_filename'], 'r') \
                        as analytics_log_file:
                    log_content = analytics_log_file.read()

                # Send client the size of the analytics
                log_content = cipher.encrypt(log_content.encode('utf-8'))

                size_of_log_content = str(len(log_content)).encode('utf-8')
                client.send(cipher.encrypt(size_of_log_content))

                client.send(log_content)

                # Notify user that it's the last day of the month
                # (New analytics dropped)
                response = cipher.decrypt(client.recv(1024)).decode('utf-8')

                if response != '!new_analytics':
                    continue

                client.send(cipher.encrypt(pickle.dumps(
                    is_last_day_of_the_month)))

                server_logger.info(f'Sent current analytics to ' \
                                   f'{client_address} successfully!')

                # Resets teacherdata back to 0 after every month.
                reset_teacherdata()

        except (ConnectionResetError, ConnectionAbortedError):
            client.close()
            return


# Server initialization function
def start_server(server, SERVER_IP, PORT, clients) -> None:
    server_logger.info('Server is starting...')
    server_logger.info(f'Loaded {CONFIG["db_filename"]} successfully.')
    server_logger.info(
        (f'Listening for connections on {SERVER_IP} through port {PORT}'))
    server.listen()

    # Indicator of how many clients are connected
    active_connections = 0

    # Lock to synchronize access to active_connections
    active_connections_lock = threading.Lock()

    def handle_client_wrapper(client, client_address, active_connections_lock) -> None:
        nonlocal active_connections

        try:
            handle_client(client, client_address)
        finally:
            with active_connections_lock:
                active_connections -= 1
                server_logger.info(f'{client_address} has disconnected.')
                server_logger.info(f'Active connections: {active_connections}')

    while True:
        try:
            client, client_address = server.accept()
            server_logger.info(f'{client_address} has connected')

            # Creates a thread for each individual client
            client_thread = threading.Thread(target=handle_client_wrapper,
                                                args=(client,
                                                      client_address,
                                                      active_connections_lock),
                                                daemon=True)
            client_thread.start()

            clients.append((client, client_address))

            with active_connections_lock:
                active_connections += 1
                server_logger.info(f'Active connections: {active_connections}')

        except OSError:
            if not server_started:
                server_logger.info('Server is terminating... [Line 946]')

            server.close()
            break


# Command line
def console() -> None:
    '''
    Runs the console of the Subbing System program.    
    '''

    # Help message
    print('Enter \'help\' for list of commands')

    # Flag
    global server_started
    server_started = False

    # List of connected clients
    clients = []

    while True:
        command = input('$ ')

        if command == 'help':
            print(LIST_OF_COMMANDS)

        elif command == 'clear':
            os.system('cls')

        elif command == 'start':
            # Prevents user from starting the server twice
            if server_started:
                print('Server is already running')
                continue

            # Create server socket
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

            # Define the server IP and the port utilized
            SERVER_IP = CONFIG['server_socket_addr'][0]
            PORT = CONFIG['server_socket_addr'][1]

            # Define server process
            server_thread = threading.Thread(
                target=start_server,
                args=(server, SERVER_IP, PORT, clients))

            # Bind the server to the address in CONFIG
            server.bind(CONFIG['server_socket_addr'])

            # Sets up database when first ran
            setup_database()

            # Starts the server
            server_thread.start()

            # Switches flag to prevent user from starting the server twice
            server_started = True

        elif command == 'terminate':
            if not server_started:
                print('The server has to start to terminate it')
                continue

            clients_connected = threading.active_count() - 2

            if clients_connected > 0:
                print(f'There are {clients_connected} client(s) connected. ' \
                    'The clients must disconnect before terminating ' \
                    'the server.')

                choice = input(
                    'Do you want to kick all the clients and terminate the ' \
                    'server (y), or keep the server running (n)? (y/n): ')

                if choice == 'y':
                    for client, client_address in clients:
                        client.close()
                        server_logger.info(f'Disconnected {client_address}')

                    server_logger.info('Server is terminating...')
                    server.close()
                    server_logger.info(f'Server has terminated.')

                    server_started = False  # Sets flag back to False.

                continue

            choice = input('Are you sure you want to terminate the server? ' \
                           '(y/n): ')

            if choice.lower() != 'y':
                continue

            server.close()
            server_thread.join()
            server_logger.info(f'Server has terminated.')
            server_thread = threading.Thread(target=start_server)

            # Switches flag statement again
            server_started = False

        elif command == 'change admin pwd':
            if server_started:
                print('The server has to terminate to change the password')
                continue

            new_admin_pwd = getpass.getpass('ENTER NEW ADMIN PASSWORD: ')

            # Hash the new admin password using Argon2
            argon2_hasher = argon2.PasswordHasher()
            hashed_password = argon2_hasher.hash(new_admin_pwd)

            CONFIG['admin_password'] = hashed_password

            database = sqlite3.connect(CONFIG['db_filename'])
            cursor = database.cursor()

            cursor.execute(
                'UPDATE userdata SET password = ? WHERE username = ?',
                (hashed_password, CONFIG['admin_username']))

            database.commit()
            database.close()

            server_logger.info('Admin password has been changed successfully')

        elif command == 'reset teacherdata':
            choice = input('Are you sure you want to reset subbings_done and '\
                           'absences in teacherdata? (y/n): ')

            if choice.lower() == 'y':
                reset_teacherdata()

        elif command == 'view server log':
            try:
                with open(CONFIG['server_log_filename'], 'r', \
                        encoding='utf-8') as log_file:
                    # Count the number of lines in the log file
                    line_count = sum(1 for line in log_file)

                    log_file.seek(0)  # Reset file pointer to the beginning

                    # Read the log content for display
                    log_content = log_file.read()

                # If the server log file is empty, notify the user
                # instead of printing an empty message.
                if log_content.strip() == '':
                    print(f'{CONFIG["server_log_filename"]} is empty.')
                else:
                    print(log_content.strip())

                    def convert_bytes(byte_size: int) -> str:
                        units = ['bytes', 'KB', 'MB', 'GB', 'TB']
                        factor = 1024  # 1KB = 1024 bytes

                        for unit in units:
                            if byte_size < factor:
                                return f'{byte_size:.2f} {unit}'
                            
                            byte_size /= factor

                        # Handles large sizes beyond TB
                        return f'{byte_size:.2f} {units[-1]}'

                    server_log_size = os.path.getsize(
                        CONFIG["server_log_filename"])

                    # Converts size to any unit (Bytes, KB, MB, GB, TB)
                    server_log_size = convert_bytes(server_log_size)

                    print(f'File size: {server_log_size}')
                    print(f'NO. of lines: {line_count}')
            except FileNotFoundError:
                print(f'Error: {CONFIG["server_log_filename"]} not found.')
            except Exception as e:
                print(f'Error: {e}')

        elif command == 'reset server log':
            choice = input(f'Are you sure you want to clear' \
                           f'{CONFIG["server_log_filename"]}? ' \
                            'This action cannot be undone. (y/n): ')

            if choice.lower() != 'y':
                continue

            try:
                with open(CONFIG['server_log_filename'], 'w', \
                        encoding='utf-8') as log_file:
                    log_file.write('')

            except FileNotFoundError:
                print(f'{CONFIG["server_log_filename"]} ' \
                      'could not be found.')
                continue

            print(f'"{CONFIG["server_log_filename"]}" has been ' \
                    'reset successfully.')

        elif command == 'exit':
            # Checks if server is alive
            if server_started:
                print('The server has to terminate before exiting.')
                continue

            choice = input('Are you sure you want to exit? (y/n): ')

            if choice.lower() == 'y':
                sys.exit()

        elif command == 'view suspicious activity':
            try:
                with open(CONFIG['suspicious_activity_log_filename'], 'r', \
                        encoding='utf-8') as log_file:
                    log_content = log_file.read()

                    # If the suspicious activity log file is empty, notify the
                    # user instead of printing an empty message.
                    if log_content.strip() == '':
                        print(f'{CONFIG["suspicious_activity_log_filename"]} '\
                              'is empty.')
                    else:
                        print(log_content.strip())
            except FileNotFoundError:
                print(f'{CONFIG["suspicious_activity_log_filename"]} ' \
                      'could not be found.')

        elif command == 'reset suspicious activity':
            choice = input(f'Are you sure you want to clear ' \
                           f'{CONFIG["suspicious_activity_log_filename"]}? ' \
                            'This action cannot be undone. (y/n): ')

            if choice.lower() != 'y':
                continue

            try:
                with open(CONFIG['suspicious_activity_log_filename'], 'w', \
                        encoding='utf-8')as log_file:
                    log_file.write('')

            except FileNotFoundError:
                print(f'{CONFIG["suspicious_activity_log_filename"]} ' \
                      'could not be found.')
                continue

            print(f'{CONFIG["suspicious_activity_log_filename"]} has been '\
                  'reset successfully.')

        elif command == 'view banned ips':
            try:
                with open(CONFIG['banned_IPs_filename'], 'r', \
                        encoding='utf-8') as log_file:
                    log_content = log_file.read().strip()

                    if log_content.strip() == '':
                        print(f'There are no banned IP\'s in ' \
                              f'{CONFIG["banned_IPs_filename"]}.')
                        continue

                    print(log_content)
            except FileNotFoundError:
                print(f'{CONFIG["banned_IPs_filename"]} could not be found.')

        elif command.split(' ')[0] == 'ban':
            ip_address = command.split(' ')[1]

            try:
                with open(CONFIG['banned_IPs_filename'], 'a+', \
                        encoding='utf-8') as log_file:
                    log_content = log_file.read()

                    if ip_address in log_content:
                        print(f'{ip_address} is already banned.')
                        continue

                    log_file.write(f'{ip_address}\n')

                print(f'{ip_address} has been banned successfully.')

            except FileNotFoundError:
                print(f'{CONFIG["banned_IPs_filename"]} could not be found.')

        elif command.split(' ')[0] == 'unban':
            ip_address = command.split(' ')[1]

            try:
                with open(CONFIG['banned_IPs_filename'], 'r+', \
                        encoding='utf-8') as log_file:
                    log_content = log_file.read().split('\n')

                    if ip_address not in log_content:
                        print(f'{ip_address} is not banned in ' \
                              f'{CONFIG["banned_IPs_filename"]}.')
                        continue

                    log_content.remove(ip_address)

                    log_content = '\n'.join(log_content)

                    log_file.seek(0)
                    log_file.truncate()

                    log_file.write(log_content)

                banned_ips.discard(ip_address)

                print(f'{ip_address} has been unbanned successfully.')

            except FileNotFoundError:
                print(f'{CONFIG["banned_IPs_filename"]} could not be found.')

        else:
            print('Unrecognized input. Please try again.')

if __name__ == '__main__':
    console()
