import hashlib
import os
import pickle
import subprocess


def run_command(user_input):
    os.system("ls " + user_input)


def calculate(user_input):
    return eval(user_input)


def load_data(blob):
    return pickle.loads(blob)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def ping(host):
    subprocess.run("ping " + host, shell=True)