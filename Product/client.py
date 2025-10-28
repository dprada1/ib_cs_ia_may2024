'''
This is the official code for the client.py file for the UAS Subbing System.
'''

import tkinter as tk
from tkinter import ttk
import socket
import threading
import time
from tkinter import messagebox
import pickle
import rsa
from cryptography.fernet import Fernet
import sys


# Essential functions
def find_icon_path() -> str:
    '''
    Returns the default icon path.
    '''
    file_path = __file__.split('\\')
    icon_file_path = []

    for i in range(len(file_path) - 1):
        icon_file_path.append(file_path[i])

    icon_file_path.append('icon.ico')
    icon_file_path = '\\'.join(icon_file_path)

    return icon_file_path

def center_window(window, width: int, height: int) -> str:
    '''
    Returns the screen geometry of a given window to make it appear in the
    center of the screen instead of the top left corner.
    '''
    screen_width = window.winfo_screenwidth()
    screen_height = window.winfo_screenheight()

    x_coordinate = int((screen_width / 2) - (width / 2))
    y_coordinate = int((screen_height / 2) - (height / 2))

    screen_geometry = f'{width}x{height}+{x_coordinate}+{y_coordinate}'
    return screen_geometry


# Config for the client (can change if needed)
CONFIG = {
    'server_ip': 'localhost',
    'server_port': 44506,
    'icon_path': find_icon_path(),
    'window_title': 'Subbing System',
    'connecting_time_delay': 2
}


# MAIN CODE
def connect(connection_event) -> None:
    '''
    Connects to the server with a nice GUI.
    '''
    connecting_window = tk.Tk()

    connecting_window.title(CONFIG['window_title'])
    connecting_window.iconbitmap(CONFIG['icon_path'])
    connecting_window.resizable(False, False)
    connecting_window.geometry(center_window(connecting_window, 300, 100))

    connecting_label = ttk.Label(connecting_window,
                                 text='Connecting to server...')
    connecting_label.pack(pady=30)

    def connect_to_server() -> None:
        while True:
            try:
                client.connect((CONFIG['server_ip'], CONFIG['server_port']))
                connecting_label.configure(
                    text='Connected to server successfully!'
                    )
                time.sleep(0.5)
                connection_event.set()
                connecting_window.withdraw()
                break
            except ConnectionRefusedError:
                connecting_label.configure(
                    text='Failed to connect to server. Trying again...'
                    )
                time.sleep(CONFIG['connecting_time_delay'])

    connecting_thread = threading.Thread(target=connect_to_server)
    connecting_thread.start()

    connecting_window.mainloop()


def banned_gui():
    banned_window = tk.Tk()

    banned_window.title(CONFIG['window_title'])
    banned_window.iconbitmap(CONFIG['icon_path'])
    banned_window.resizable(False, False)
    banned_window.geometry(center_window(banned_window, 450, 200))

    banned_label = ttk.Label(banned_window,
                             text='You have been banned from the ' \
                                'Subbing System.',
                             foreground='red',
                             font=('Segoe UI', 15))
    banned_label.grid(row=0, padx=5, pady=5)

    reason_for_ban_label = ttk.Label(banned_window,
                                     text='Reason: Suspicious activity',
                                     font=('Segoe UI', 15, 'bold'))
    reason_for_ban_label.grid(row=1, padx=5, pady=5)

    banned_window.mainloop()


class MainApplication(tk.Tk):
    def __init__(self) -> None:
        super().__init__()

        self.title(CONFIG['window_title'])
        self.iconbitmap(CONFIG['icon_path'])
        self.resizable(False, False)
        self.geometry(center_window(self, 800, 500))

        self.notebook = ttk.Notebook(self)
        self.notebook.grid(sticky=tk.NSEW)

    def add_tab(self, root, title) -> None:
        self.notebook.add(root, text=title)

    def switch_tab(self, pos) -> None:
        self.notebook.select(pos)


class Login(tk.Tk):
    def __init__(self) -> None:
        super().__init__()

        self.title(f'{CONFIG["window_title"]} - Login')
        self.iconbitmap(CONFIG['icon_path'])
        self.resizable(False, False)
        self.geometry(center_window(self, 300, 150))

        self.username_label = ttk.Label(self, text='Username: ')
        self.username_label.grid(column=0, row=0, padx=5, pady=5, sticky=tk.W)

        self.username_entry = ttk.Entry(self, width=30)
        self.username_entry.grid(column=1, row=0, padx=5, pady=5, sticky=tk.E)

        self.password_label = ttk.Label(self, text='Password: ')
        self.password_label.grid(column=0, row=1, padx=5, pady=5, sticky=tk.W)

        self.password_entry = ttk.Entry(self, width=30, show='*')
        self.password_entry.grid(column=1, row=1, padx=5, pady=5, sticky=tk.E)

        def submit() -> None:
            username = self.username_entry.get()
            password = self.password_entry.get()

            if username.strip() == '':
                self.response_label.configure(text='Username field is empty. '\
                                              'Please try again.',
                                              foreground='black')
                return

            if password.strip() == '':
                self.response_label.configure(text='Password field is empty. '\
                                              'Please try again.',
                                              foreground='black')
                return

            try:
                client.send(rsa.encrypt(username.encode('utf-8'),
                                        server_public_key))
                client.send(rsa.encrypt(password.encode('utf-8'),
                                        server_public_key))

            except ConnectionResetError:
                messagebox.showerror(
                    title=CONFIG['window_title'],
                    message='There was an issue connecting to the server. ' \
                    'Please try connecting another time.')
                return
            except ConnectionAbortedError:
                messagebox.showerror(
                    title=CONFIG['window_title'],
                    message='There was an issue connecting to the server. ' \
                    'Please try connecting another time.')
                return

            response = pickle.loads(rsa.decrypt(client.recv(1024),
                                                private_key))

            response_code = response[0]
            status = response[1]

            if status == '!banned':
                banned_gui()
                sys.exit()

            if response_code == '!login_successful':
                self.response_label.configure(text='Login Successful!',
                                              foreground = 'green')
                login.destroy()

            elif response_code == '!login_unsuccessful_username':
                self.response_label.configure(text='Username is incorrect. ' \
                                              'Please try again.',
                                              foreground='red')

            elif response_code == '!login_unsuccessful_password':
                self.response_label.configure(text='Password is incorrect. ' \
                                              'Please try again.',
                                              foreground='red')

        self.submit_button = ttk.Button(self,
                                        text='Submit',
                                        command=submit,
                                        width=15)
        self.submit_button.grid(column=1, row=2, padx=5, pady=5, sticky=tk.E)

        self.response_label = ttk.Label(self)
        self.response_label.grid(column=0, row=3, columnspan=2, padx=5, pady=5)


class Attendance(ttk.Frame):
    def __init__(self, master, teachers) -> None:
        super().__init__(master)

        self.teachers_labelframe = ttk.LabelFrame(self, text='Teachers')
        self.teachers_labelframe.grid(column=0, row=0, padx=5, pady=5)

        self.teachers_listbox = tk.Listbox(self.teachers_labelframe,
                                            width=30,
                                            height=20,
                                            selectmode=tk.SINGLE)
        self.teachers_listbox.grid(row=0, padx=5, pady=5)

        self.teachers_search_entry = ttk.Entry(self.teachers_labelframe,
                                               width=30)
        self.teachers_search_entry.grid(row=1, padx=5, pady=5)

        self.absent_teachers_labelframe = ttk.Labelframe(
            self,
            text='Absent Teachers')
        self.absent_teachers_labelframe.grid(column=1, row=0, padx=5, pady=5)

        self.absent_teachers_listbox = tk.Listbox(
            self.absent_teachers_labelframe,
            width=30,
            height=20,
            selectmode=tk.SINGLE)
        self.absent_teachers_listbox.grid(row=0, padx=5, pady=5)

        def clear_all():
            choice = messagebox.askyesno(
                title=CONFIG['window_title'],
                message='Are you sure you want to clear the absent teachers?')

            if choice:
                self.absent_teachers_listbox.delete(0, tk.END)

        self.clear_absent_teachers_listbox = ttk.Button(
            self.absent_teachers_labelframe,
            text='Clear All',
            width=12,
            command=clear_all)
        self.clear_absent_teachers_listbox.grid(row=1,
                                                padx=5,
                                                pady=5,
                                                sticky=tk.W)

        def submit():
            extra_msg = ''

            if not self.absent_teachers_listbox.get(0, tk.END):
                extra_msg = '\n"Absent teachers" is empty.'

            choice = messagebox.askyesno(
                title=CONFIG['window_title'],
                message=f'Are you sure you want to submit to the server?' \
                        f'{extra_msg}')

            if choice:
                absent_teachers = self.absent_teachers_listbox.get(0, tk.END)
                absent_teachers = list(absent_teachers)

                try:
                    client.send(cipher.encrypt(
                        '!submit_attendance'.encode('utf-8')))
                    client.send(cipher.encrypt(pickle.dumps(absent_teachers)))

                    messagebox.showinfo(
                        title=CONFIG['window_title'],
                        message='Absent teachers were submitted to the ' \
                            'server successfully!')

                except ConnectionResetError:
                    messagebox.showerror(
                        title=CONFIG['window_title'],
                        message='There was an issue connecting to the server.'\
                        ' Please try connecting another time.')

        self.submit_button = ttk.Button(self.absent_teachers_labelframe,
                                        text='Submit',
                                        command=submit,
                                        width=12)
        self.submit_button.grid(row=1, padx=5, pady=5, sticky=tk.E)

        def update(data):
            self.teachers_listbox.delete(0, 'end')

            for item in data:
                self.teachers_listbox.insert('end', item)

        def search(event):
            query = self.teachers_search_entry.get()

            if query == '':
                data = teachers
            else:
                data = []

                for item in teachers:
                    if query.lower() in item.lower():
                        data.append(item)

            update(data)

        self.teachers_search_entry.bind('<KeyRelease>', search)

        def popup(event):
            try:
                self.add_menu.tk_popup(event.x_root, event.y_root)

                selected_teacher = self.teachers_listbox.get(
                    self.teachers_listbox.curselection())

                if selected_teacher not in self.absent_teachers_listbox.get(0,
                                                                        'end'):
                    self.absent_teachers_listbox.insert('end',
                                                        selected_teacher)
            finally:
                self.add_menu.grab_release()

        self.add_menu = tk.Menu(self.teachers_listbox, tearoff = 0)
        self.add_menu.add_command(label = 'Add')

        self.teachers_listbox.bind('<Button-3>', popup)

        def popup_remove(event):
            try:
                self.remove_menu.tk_popup(event.x_root, event.y_root)

                self.absent_teachers_listbox.delete(
                    self.absent_teachers_listbox.curselection())
            finally:
                self.remove_menu.grab_release()

        self.remove_menu = tk.Menu(self.absent_teachers_listbox, tearoff=0)
        self.remove_menu.add_command(label='Remove')

        self.absent_teachers_listbox.bind('<Button-3>', popup_remove)

        for teacher in teachers:
            self.teachers_listbox.insert('end', teacher)


class Whosubs(ttk.Frame):
    def __init__(self, master) -> None:
        super().__init__(master)

        # This frame contains the 8 different class listboxes for each period
        self.class_submission_frame = ttk.Frame(self)
        self.class_submission_frame.grid(row=0, column=0, sticky=tk.NSEW)

        # This frame contains the right side class search listbox ONLY
        self.class_search_frame = ttk.Frame(self)
        self.class_search_frame.grid(column=1, row=0, sticky=tk.NSEW)

        # This frame contains the 8 different teacher comboboxes for each
        # period POST class submission
        self.post_class_submission_frame = ttk.Frame(self)

        # green, yellow, orange
        self.TEACHERS = []
        self.who_subs_output = []
        self.CLASSES = []

    def switch_to_output_frame(self):
        # Deletes widgets from the first frame
        self.class_submission_frame.destroy()
        self.class_search_frame.destroy()

        self.post_class_submission_frame.grid(row=0, column=0, sticky=tk.NSEW)

        # This is a second frame for the validation button
        self.post_class_submission_frame2 = ttk.Frame(self)
        self.post_class_submission_frame2.grid(row=1, column=0, sticky=tk.NSEW)

        try:
            # Requests for default teacher
            client.send(cipher.encrypt('!default_teacher'.encode('utf-8')))
            default_teacher = cipher.decrypt(client.recv(2048)).decode('utf-8')

            period_1A_comboboxes = whosubs_GUI.create_teacher_dropdown_menus(
                (0, 0), '1A', default_teacher)

            period_2A_comboboxes = whosubs_GUI.create_teacher_dropdown_menus(
                (1, 0), '2A', default_teacher)

            period_3A_comboboxes = whosubs_GUI.create_teacher_dropdown_menus(
                (2, 0), '3A', default_teacher)

            period_4A_comboboxes = whosubs_GUI.create_teacher_dropdown_menus(
                (3, 0), '4A', default_teacher)

            period_1B_comboboxes = whosubs_GUI.create_teacher_dropdown_menus(
                (0, 1), '1B', default_teacher)

            period_2B_comboboxes = whosubs_GUI.create_teacher_dropdown_menus(
                (1, 1), '2B', default_teacher)

            period_3B_comboboxes = whosubs_GUI.create_teacher_dropdown_menus(
                (2, 1), '3B', default_teacher)

            period_4B_comboboxes = whosubs_GUI.create_teacher_dropdown_menus(
                (3, 1), '4B', default_teacher)

            comboboxes = [period_1A_comboboxes,
                        period_2A_comboboxes,
                        period_3A_comboboxes,
                        period_4A_comboboxes,
                        period_1B_comboboxes,
                        period_2B_comboboxes,
                        period_3B_comboboxes,
                        period_4B_comboboxes]

            whosubs_GUI.create_submit_validation_button((3, 2), comboboxes)

        except ConnectionResetError:
            messagebox.showerror(
                title=CONFIG['window_title'],
                message='There was an issue connecting to the server. ' \
                'Please try connecting another time.')

    def create_period_listbox(self, coords: tuple, period: str) -> tk.Listbox:
        period_labelframe = ttk.LabelFrame(
            self.class_submission_frame,
            text=period)

        period_labelframe.grid(
            column=coords[0],
            row=coords[1],
            padx=5,
            pady=5,
            sticky=tk.N)

        period_listbox = tk.Listbox(
            period_labelframe,
            width=20,
            height=10,
            selectmode=tk.SINGLE)

        period_listbox.grid(padx=5, pady=5)

        def popup(event):
            try:
                remove_menu.tk_popup(event.x_root, event.y_root)

                period_listbox.delete(period_listbox.curselection())
            finally:
                remove_menu.grab_release()

        remove_menu = tk.Menu(period_listbox, tearoff = 0)
        remove_menu.add_command(label='Remove')

        period_listbox.bind('<<Button-3>>', popup)

        return period_listbox

    def create_class_search_listbox(self, coords: tuple, CLASSES: list):
        self.class_search_labelframe = ttk.LabelFrame(self.class_search_frame,
                                                      text='Search Class')

        self.class_search_labelframe.grid(column=coords[0],
                                          row=coords[1],
                                          padx=5,
                                          pady=5)

        self.class_search_listbox = tk.Listbox(self.class_search_labelframe,
                                               width=25,
                                               height=10,
                                               selectmode=tk.SINGLE)
        self.class_search_listbox.grid(row=0, padx=5, pady=5, sticky=tk.N)

        self.class_search_entry = ttk.Entry(self.class_search_labelframe,
                                            width = 25)

        self.class_search_entry.grid(row=1, padx=5, pady=5)

        def update(data):
            self.class_search_listbox.delete(0, 'end')  # Clears listbox

            for item in data:
                self.class_search_listbox.insert('end', item)

        def search(event):
            query = self.class_search_entry.get()

            if query == '':
                data = CLASSES
            else:
                data = []

                for item in CLASSES:
                    if query.lower() in item.lower():
                        data.append(item)

            update(data)

        update(CLASSES)

        self.class_search_entry.bind('<KeyRelease>', search)

        # RIGHT CLICK MENU
        def popup(event):
            try:
                self.add_to_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.add_to_menu.grab_release()

        self.add_to_menu = tk.Menu(self.class_search_listbox, tearoff = 0)

        self.class_search_listbox.bind('<Button-3>', popup)

        # Sub menu
        def add_class_to(period):
            class_ = self.class_search_listbox.get(
                self.class_search_listbox.curselection())

            period_listbox = period_listboxes[periods.index(period)]

            if class_ not in period_listbox.get(0, tk.END):
                period_listbox.insert('end', class_)

        periods = ['1A', '2A', '3A', '4A', '1B', '2B', '3B', '4B']

        period_listboxes = [period_1a_listbox,
                            period_2a_listbox,
                            period_3a_listbox,
                            period_4a_listbox,
                            period_1b_listbox,
                            period_2b_listbox,
                            period_3b_listbox,
                            period_4b_listbox]

        self.period_menu = tk.Menu(self.add_to_menu, tearoff = 0)

        for period in periods:
            self.period_menu.add_command(
                label = period, command = lambda p = period: add_class_to(p))

        self.add_to_menu.add_cascade(label = 'Add to', menu = self.period_menu)

        # SECOND RIGHT CLICK MENU
        def popup_1a(event):
            try:
                self.remove_1a_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.remove_1a_menu.grab_release()

        def popup_2a(event):
            try:
                self.remove_2a_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.remove_2a_menu.grab_release()

        def popup_3a(event):
            try:
                self.remove_3a_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.remove_3a_menu.grab_release()

        def popup_4a(event):
            try:
                self.remove_4a_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.remove_4a_menu.grab_release()

        def popup_1b(event):
            try:
                self.remove_1b_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.remove_1b_menu.grab_release()

        def popup_2b(event):
            try:
                self.remove_2b_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.remove_2B_menu.grab_release()

        def popup_3b(event):
            try:
                self.remove_3b_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.remove_3B_menu.grab_release()

        def popup_4b(event):
            try:
                self.remove_4b_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.remove_4B_menu.grab_release()

        def remove_class_from_1A():
            period_1a_listbox.delete(period_1a_listbox.curselection())

        def remove_class_from_2A():
            period_2a_listbox.delete(period_2a_listbox.curselection())

        def remove_class_from_3A():
            period_3a_listbox.delete(period_3a_listbox.curselection())

        def remove_class_from_4A():
            period_4a_listbox.delete(period_4a_listbox.curselection())

        def remove_class_from_1B():
            period_1b_listbox.delete(period_1b_listbox.curselection())

        def remove_class_from_2B():
            period_2b_listbox.delete(period_2b_listbox.curselection())

        def remove_class_from_3B():
            period_3b_listbox.delete(period_3b_listbox.curselection())

        def remove_class_from_4B():
            period_4b_listbox.delete(period_4b_listbox.curselection())

        self.remove_1a_menu = tk.Menu(period_1a_listbox, tearoff = 0)
        self.remove_1a_menu.add_command(label = 'Remove',
                                        command = remove_class_from_1A)

        self.remove_2a_menu = tk.Menu(period_2a_listbox, tearoff = 0)
        self.remove_2a_menu.add_command(label = 'Remove',
                                        command = remove_class_from_2A)

        self.remove_3a_menu = tk.Menu(period_3a_listbox, tearoff = 0)
        self.remove_3a_menu.add_command(label = 'Remove',
                                        command = remove_class_from_3A)

        self.remove_4a_menu = tk.Menu(period_4a_listbox, tearoff = 0)
        self.remove_4a_menu.add_command(label = 'Remove',
                                        command = remove_class_from_4A)

        self.remove_1b_menu = tk.Menu(period_1b_listbox, tearoff = 0)
        self.remove_1b_menu.add_command(label = 'Remove',
                                        command = remove_class_from_1B)

        self.remove_2b_menu = tk.Menu(period_2b_listbox, tearoff = 0)
        self.remove_2b_menu.add_command(label = 'Remove',
                                        command = remove_class_from_2B)

        self.remove_3b_menu = tk.Menu(period_3b_listbox, tearoff = 0)
        self.remove_3b_menu.add_command(label = 'Remove',
                                        command = remove_class_from_3B)

        self.remove_4b_menu = tk.Menu(period_4b_listbox, tearoff = 0)
        self.remove_4b_menu.add_command(label = 'Remove',
                                        command = remove_class_from_4B)

        period_1a_listbox.bind('<Button-3>', popup_1a)
        period_2a_listbox.bind('<Button-3>', popup_2a)
        period_3a_listbox.bind('<Button-3>', popup_3a)
        period_4a_listbox.bind('<Button-3>', popup_4a)
        period_1b_listbox.bind('<Button-3>', popup_1b)
        period_2b_listbox.bind('<Button-3>', popup_2b)
        period_3b_listbox.bind('<Button-3>', popup_3b)
        period_4b_listbox.bind('<Button-3>', popup_4b)

    def create_who_subs_submit_button(self, coords: tuple, listboxes: list):
        '''
        This function creates the who submits button.
        '''
        def submit_whosubs() -> list:
            try:
                client.send(cipher.encrypt('!who_subs'.encode('utf-8')))

                who_subs_data = []

                for period_listbox in listboxes:
                    classes = period_listbox.get(0,tk.END)

                    who_subs_data.append(classes)
                    self.CLASSES.append(classes)

                client.send(cipher.encrypt(pickle.dumps(who_subs_data)))

                who_subs_output = pickle.loads(
                    cipher.decrypt(client.recv(2048)))

                self.TEACHERS = who_subs_output

                self.switch_to_output_frame()

            except ConnectionResetError:
                messagebox.showerror(
                    title=CONFIG['window_title'],
                    message='There was an issue connecting to the server. ' \
                    'Please try connecting another time.')

            '''except Exception as e:
                messagebox.showerror(
                    title=CONFIG['window_title'],
                    message=f'An exception occurred:\n{e}')
                print(e)'''

        self.submit_button = ttk.Button(self.class_submission_frame,
                                        text = 'Submit',
                                        command = submit_whosubs)

        self.submit_button.grid(column = coords[0],
                                row = coords[1],
                                padx = 5,
                                pady = 5,
                                sticky = 'E')

    def create_teacher_dropdown_menus(self,
                                      coords: tuple,
                                      title: str,
                                      default_teacher: str) -> list:
        self.selected_teacher = tk.StringVar()

        self.period_labelframe = ttk.Labelframe(
            self.post_class_submission_frame,
            text=title,
            width=2000)

        self.period_labelframe.grid(
            column=coords[0], row=coords[1], padx=5, pady=5, sticky=tk.N)

        self.comboboxes = []

        periods = ['1A', '2A', '3A', '4A', '1B', '2B', '3B', '4B']

        classes = self.CLASSES[periods.index(title)]

        if not classes:
            empty_label = ttk.Label(self.period_labelframe,
                                    text=f'{title} is empty.')
            empty_label.grid(padx=5, pady=5)

            return self.comboboxes

        for class_ in classes:
            self.class_labelframe = ttk.Labelframe(self.period_labelframe,
                                                   text=class_)

            self.class_labelframe.grid(padx=5, pady=5)

            self.selected_teacher = tk.StringVar()

            self.combobox = ttk.Combobox(self.class_labelframe,
                                         textvariable=self.selected_teacher)

            self.combobox.grid(padx=5, pady=5)

            try:
                self.combobox['values'] = self.TEACHERS[periods.index(title)]

                self.combobox.set(self.TEACHERS[periods.index(title)][0])

                self.comboboxes.append(self.combobox)
            except IndexError:
                self.combobox['values'] = [default_teacher]

                # Sets official substitute teacher as default option
                self.combobox.set(default_teacher)

                # Shows message warning to client that there are no viable
                # subs for the given class in the given period.
                def show_warning_message(class_, title):
                    messagebox.showwarning(title=CONFIG['window_title'],
                        message=f'WARNING: "{class_}" in period {title} has ' \
                                f'no substitute teachers. Default substitute '\
                                'teacher has applied. Please do NOT ' \
                                'select the same subsitute teacher for the ' \
                                'same period.')

                show_warning_message_thread = threading.Thread(
                    target=show_warning_message,
                    args=(class_, title),
                    daemon=True)

                show_warning_message_thread.start()

        return self.comboboxes

    def create_submit_validation_button(self, coords: tuple, comboboxes: list):
        def submit_to_server():
            choice = messagebox.askyesno(
                title=CONFIG['window_title'],
                message='Are you sure you want to submit to the server?')

            if not choice:
                return

            teachers = []

            for period in comboboxes:
                for combobox in period:
                    teachers.append(combobox.get())

            try:
                client.send(cipher.encrypt(
                    '!submit_who_subs'.encode('utf-8')))
                client.send(cipher.encrypt(pickle.dumps(teachers)))

                messagebox.showinfo(
                    title=CONFIG['window_title'],
                    message='Who_subs has been successfully sent to the ' \
                            'server!')

            except ConnectionResetError:
                messagebox.showerror(
                    title=CONFIG['window_title'],
                    message='There was an issue connecting to the server. ' \
                    'Please try connecting another time.')

        self.submit_validation_button = ttk.Button(
            self.post_class_submission_frame,
            text='Submit #2',
            command=submit_to_server)

        self.submit_validation_button.grid(column=coords[0],
                                           row=coords[1],
                                           padx=5,
                                           pady=5,
                                           sticky=tk.E)


class Analytics(ttk.Frame):
    def __init__(self, master) -> None:
        super().__init__(master)

        # Create main frame
        self.main_frame = ttk.Frame(self, width=800, height=500)
        self.main_frame.grid()

        # Create a canvas to contain the tables
        self.canvas = tk.Canvas(self.main_frame, width=770, height=460)
        self.canvas.grid(column=0, row=0, padx=5, pady=5, sticky=tk.NSEW)

        # Create a vertical scrollbar FOR the canvas
        self.scrollbar = ttk.Scrollbar(self,
                                       orient='vertical',
                                       command=self.canvas.yview)
        self.scrollbar.grid(column=1, row=0, sticky=tk.NS)

        # Configure the scrollbar to control the canvas scrolling
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.bind('<Configure>', lambda e: self.canvas.configure(
            scrollregion=self.canvas.bbox('all')))

        # Create a frame inside the canvas to hold the tables
        self.tables_frame = ttk.Frame(self.canvas)
        self.tables_frame.grid()

        # Add that new frame to a window in the canvas
        self.canvas.create_window((0, 0), window=self.tables_frame, anchor=tk.NW)

        # Notifies the user of new analytics when it's the first of the month
        def check_for_analytics() -> None:
            # Requests teacher analytics data from server
            try:
                client.send(cipher.encrypt(
                    '!send_current_analytics'.encode('utf-8')))
            except ConnectionResetError:
                messagebox.showerror(
                    title=CONFIG['window_title'],
                    message='There was an issue connecting to the server. ' \
                    'Please try connecting another time.')
                return

            try:
                analytics_data_exists = pickle.loads(
                    cipher.decrypt(client.recv(1024)))
                
                if not analytics_data_exists:
                    messagebox.showinfo(
                        title=CONFIG['window_title'],
                        message='Analytics data is empty. ' \
                            'Every month it will be updated with new data.')
                    return

                # Receives size of analytics_data to prevent a buffer overflow
                analytics_data_size = cipher.decrypt(client.recv(1024))
                analytics_data_size = int(analytics_data_size.decode('utf-8'))

                analytics_data = client.recv(analytics_data_size + 1024)
                analytics_data = cipher.decrypt(analytics_data).decode('utf-8')

                # The .strip() method removes the "\n" at the end
                analytics_data = analytics_data.strip()
            except ConnectionResetError:
                messagebox.showerror(title=CONFIG['window_title'],
                                     message='The server has terminated ' \
                                        'abruptly.\nPlease try again at ' \
                                        'another time.')

            # If there is more than 1 record, split analytics_data into
            # a list. If not, strip it to remove the "\n" at the end
            if len(analytics_data.split('\n')) > 1:
                analytics_data = analytics_data.split('\n')
            else:
                analytics_data = analytics_data

            analytics_data.reverse()

            for i, month in enumerate(analytics_data):
                date = month.split(': ')[0]
                data = month.split(': ')[1]

                AnalyticsTable(self.tables_frame, date, (0, i), data)

                '''
                This is code that actually fixes the scrollbar issue. However,
                this means that you won't be able to creates instances of these
                objects using classes. Do what you gotta do.
                '''

                '''
                for i in range(4):
                    date_labelframe = ttk.Labelframe(self.tables_frame,
                                                    text=f'Table {i}',
                                                    width=500,
                                                    height=260)
                    date_labelframe.grid(column=0, row=i, padx=5, pady=5)

                    tree = ttk.Treeview(date_labelframe, columns=('Full Name',
                                                            'Subbings Done',
                                                            'Absences',
                                                            'Slack'))

                    # Define headings
                    tree.heading("#0", text="ID")  # ID column (hidden)
                    tree.heading("Full Name", text="Full Name")
                    tree.heading("Subbings Done", text="Subbings Done")
                    tree.heading("Absences", text="Absences")
                    tree.heading("Slack", text="Slack")

                    # Define columns
                    tree.column("#0",
                                stretch=False,
                                width=0)  # ID column (hidden)
                    tree.column("Full Name",
                                anchor=tk.CENTER,
                                width=130,
                                stretch=True)
                    tree.column("Subbings Done",
                                anchor=tk.CENTER,
                                width=100,
                                stretch=True)
                    tree.column("Absences",
                                anchor=tk.CENTER,
                                width=100,
                                stretch=True)
                    tree.column("Slack",
                                anchor=tk.CENTER,
                                width=100,
                                stretch=True)

                    # Pack the Treeview widget
                    tree.grid(column=0, row=0, padx=5, pady=5, rowspan=2)

                    # Combobox area
                    sorting_frame = ttk.Frame(date_labelframe)
                    sorting_frame.grid(column=2, row=0, sticky=tk.N)

                    sort_options = ['Highest Slack', 'Lowest Slack']

                    sort_labelframe = ttk.LabelFrame(sorting_frame,
                                                    text='Sort by')
                    sort_labelframe.grid(column=0,
                                        row=0,
                                        padx=5,
                                        pady=5,
                                        sticky=tk.NW)

                    sort_combobox = ttk.Combobox(sort_labelframe,
                                                values=sort_options,
                                                state='readonly')
                    sort_combobox.set(sort_options[0]) # Sets default value
                    sort_combobox.grid(column=0,
                                    row=1,
                                    padx=5,
                                    pady=5,
                                    sticky=tk.NW)
                    sort_combobox.bind('<<ComboboxSelected>>', self.sort_table)
                '''

            try:
                # Requests if there are new analytics
                # (so the user can check them out.)
                client.send(cipher.encrypt('!new_analytics'.encode('utf-8')))

                is_last_day_of_the_month = pickle.loads(
                    cipher.decrypt(client.recv(2048)))
            except ConnectionResetError:
                messagebox.showerror('The server has terminated abruptly.\n' \
                                     'Please try again at another time.')

            if not is_last_day_of_the_month:
                return

            # If it's the last day of the month,
            # ask the user if they want to see it
            choice = messagebox.askyesno(
                title=f'{CONFIG["window_title"]} - NEW ANALYTICS!',
                message='New analytics have dropped! Do you want to see them?')

            if choice:
                App.switch_tab(2) # Switches to analytics tab

        analytics_check_thread = threading.Thread(target=check_for_analytics)
        analytics_check_thread.start()


class AnalyticsTable(ttk.Frame):
    def __init__(self, master, title: str, coords: tuple, data) -> None:
        super().__init__(master)

        # Main labelframe
        self.date_labelframe = ttk.Labelframe(master,
                                              text=title,
                                              width=500,
                                              height=250)
        self.date_labelframe.grid(column=coords[0],
                                  row=coords[1],
                                  padx=5,
                                  pady=5)

        self.tree = ttk.Treeview(self.date_labelframe,
                                 columns=('Full Name',
                                          'Subbings Done',
                                          'Absences',
                                          'Slack'))

        # Define headings
        self.tree.heading("#0", text="ID")  # ID column (hidden)
        self.tree.heading("Full Name", text="Full Name")
        self.tree.heading("Subbings Done", text="Subbings Done")
        self.tree.heading("Absences", text="Absences")
        self.tree.heading("Slack", text="Slack")

        # Define columns
        self.tree.column("#0", stretch=False, width=0)  # ID column (hidden)
        self.tree.column("Full Name",
                         anchor=tk.CENTER,
                         width=130,
                         stretch=True)
        self.tree.column("Subbings Done",
                         anchor=tk.CENTER,
                         width=100,
                         stretch=True)
        self.tree.column("Absences",
                         anchor=tk.CENTER,
                         width=100,
                         stretch=True)
        self.tree.column("Slack", anchor=tk.CENTER, width=100, stretch=True)

        # Pack the Treeview widget
        self.tree.grid(column=0, row=0, padx=5, pady=5, rowspan=2)

        # Set column weights to make them expand with the window
        self.date_labelframe.columnconfigure(0, weight=1)
        self.date_labelframe.rowconfigure(0, weight=1)

        # Combobox area
        self.sorting_frame = ttk.Frame(self.date_labelframe)
        self.sorting_frame.grid(column=2, row=0, sticky=tk.N)

        sort_options = ['Highest Slack', 'Lowest Slack']

        self.sort_labelframe = ttk.LabelFrame(self.sorting_frame,
                                              text='Sort by')
        self.sort_labelframe.grid(column=0,
                                  row=0,
                                  padx=5,
                                  pady=5,
                                  sticky=tk.NW)

        self.sort_combobox = ttk.Combobox(self.sort_labelframe,
                                          values=sort_options,
                                          state='readonly')
        self.sort_combobox.set(sort_options[0]) # Sets default value
        self.sort_combobox.grid(column=0, row=1, padx=5, pady=5, sticky=tk.NW)
        self.sort_combobox.bind('<<ComboboxSelected>>', self.sort_table)

        # Insert data into tree
        self.insert_data(data)

    def sort_table(self, event):
        self.selected_order = self.sort_combobox.get()

        self.column_to_sort = 'Slack'

        if self.selected_order == 'Highest Slack':
            self.order = 'desc'
        elif self.selected_order == 'Lowest Slack':
            self.order = 'asc'
        else:
            self.order = 'desc'

        for col in self.tree['columns']:
            self.tree.heading(
                col,
                text=col,
                command=lambda c=col: self.sort_treeview(c, self.order))

    def sort_treeview(self, col, reverse):
        '''
        Sorts the treeview based on whichever column is selected in the
        treeview. This only happens when the user selects a mode in the
        combobox and clicks on a column.
        '''
        # Get all the items in the Treeview
        items = [(self.tree.set(k, col), k) for k in self.tree.get_children('')]

        # Sort the items
        items.sort(key=lambda x: (int(x[0]) if x[0].isdigit() or
            (x[0][0] == '-' and x[0][1:].isdigit()) else float('-inf'), x[1]),
            reverse=reverse == 'desc')

        # Rearrange the items in the Treeview
        for index, (val, k) in enumerate(items):
            self.tree.move(k, "", index)

    def insert_data(self, data):
        '''
        Inserts data into treeview.
        '''
        data = data.split('; ')

        for teacher_data in data:
            teacher_data = teacher_data.split(', ')

            full_name = teacher_data[0]
            subbings_done = teacher_data[1]
            absences = teacher_data[2]
            slack = teacher_data[3]


            # Inserts teacher data into the treeview for every teacher
            self.tree.insert(
                '',
                'end',
                values=[full_name, subbings_done, absences, slack])


if __name__ == '__main__':
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    connection_event = threading.Event()

    connecting_thread = threading.Thread(target=connect,
                                         args=(connection_event,))
    connecting_thread.start()
    connection_event.wait()

    # Generates new keys (they reset every session)
    public_key, private_key = rsa.newkeys(1024)

    # Receive server's public key
    server_public_key = rsa.PublicKey.load_pkcs1(client.recv(1024))

    # Send public key to server
    client.send(public_key.save_pkcs1())

    # Receive AES key encrypted with client's public key
    encrypted_aes_key = client.recv(1024)
    aes_key = rsa.decrypt(encrypted_aes_key, private_key)

    # Initialize Fernet cipher with shared AES key
    cipher = Fernet(aes_key)

    
    # SECURITY CHECKUP.
    status = rsa.decrypt(client.recv(1024), private_key).decode('utf-8')

    if status == '!banned':
        banned_gui()
        sys.exit()

    # LOGIN
    login = Login()
    login.mainloop()


    # CLARIFICATION: Post-login, we use a shared AES key instead of an RSA key
    # because it's faster when sending large objects.

    # Requests and receives attendance info
    try:
        client.send(cipher.encrypt('!attendance'.encode('utf-8')))

        # Receives attendance size to prevent buffer overflow
        attendance_size = pickle.loads(cipher.decrypt(client.recv(1024)))

        # Receives attendance
        teachers = cipher.decrypt(client.recv(attendance_size + 1024))
        teachers = pickle.loads(teachers)

    except ConnectionResetError:
        messagebox.showerror(
            title=CONFIG['window_title'],
            message='There was an issue connecting to the server. ' \
            'Please try connecting at another time.')
        sys.exit()

    # Requests and receives list of classes from server
    try:
        client.send(cipher.encrypt('!classes'.encode('utf-8')))

        # Receives size of classes to prevent buffer overflow
        classes_size = pickle.loads(cipher.decrypt(client.recv(1024)))

        # Receives list of classes
        CLASSES = cipher.decrypt(client.recv(classes_size + 1024))
        CLASSES = pickle.loads(CLASSES)

    except ConnectionResetError:
        messagebox.showerror(
            title=CONFIG['window_title'],
            message='There was an issue connecting to the server. ' \
            'Please try connecting another time.')
        sys.exit()

    App = MainApplication()

    attendance_GUI = Attendance(App, teachers)
    whosubs_GUI = Whosubs(App)
    analytics_GUI = Analytics(App)

    App.add_tab(attendance_GUI, 'Attendance')
    App.add_tab(whosubs_GUI, 'Who Subs?')
    App.add_tab(analytics_GUI, 'Analytics')

    period_1a_listbox = whosubs_GUI.create_period_listbox((0, 0), '1A')
    period_2a_listbox = whosubs_GUI.create_period_listbox((1, 0), '2A')
    period_3a_listbox = whosubs_GUI.create_period_listbox((2, 0), '3A')
    period_4a_listbox = whosubs_GUI.create_period_listbox((3, 0), '4A')
    period_1b_listbox = whosubs_GUI.create_period_listbox((0, 1), '1B')
    period_2b_listbox = whosubs_GUI.create_period_listbox((1, 1), '2B')
    period_3b_listbox = whosubs_GUI.create_period_listbox((2, 1), '3B')
    period_4b_listbox = whosubs_GUI.create_period_listbox((3, 1), '4B')

    class_search_listbox = whosubs_GUI.create_class_search_listbox(
        (4, 0),
        CLASSES)

    listboxes = [period_1a_listbox,
                 period_2a_listbox,
                 period_3a_listbox,
                 period_4a_listbox,
                 period_1b_listbox,
                 period_2b_listbox,
                 period_3b_listbox,
                 period_4b_listbox]

    who_subs_submit_button = whosubs_GUI.create_who_subs_submit_button(
        (3, 2),
        listboxes)

    App.mainloop()
