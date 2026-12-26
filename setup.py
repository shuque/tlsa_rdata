from setuptools import setup

setup(name='tlsa_rdata',
      version='0.4.0',
      scripts=['tlsa_rdata.py'],
      install_requires=['cryptography>=3.1'],
      python_requires='>=3.6',
      description='Generate DNS TLSA record rdata',
      author='Shumon Huque',
      author_email='shuque@gmail.com',
      url='https://github.com/shuque/tlsa_rdata',

      long_description = \
      """tlsa_rdata is a python program to generate DNS TLSA record rdata.""",
      )
