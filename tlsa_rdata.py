#!/usr/bin/env python3

"""
Generate DNS TLSA record data from a given X.509 certificate and
parameters.
Author: Shumon Huque <shuque@gmail.com>
"""

import sys
import argparse
import hashlib
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization


__version__ = "0.4.0"
__description__ = f"""\
Version {__version__}
Generate DNS TLSA record data from X.509 certificate and parameters."""

def process_arguments():
    """Process command line arguments"""

    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=__description__)
    parser.add_argument("-v", "--verbose", action="count", default=0,
                        help="increase output verbosity")
    parser.add_argument("filename",
                        help="X.509 certificate file in PEM format")
    parser.add_argument("usage", type=int,
                        choices=[0, 1, 2, 3],
                        help="TLSA usage field (0, 1, 2, or 3)")
    parser.add_argument("selector", type=int,
                        choices=[0, 1],
                        help="TLSA selector: 0 (full cert), 1 (publickey)")
    parser.add_argument("matchtype", metavar="matchingtype", type=int,
                        choices=[0, 1, 2],
                        help="TLSA matching type: 0 (full), 1 (sha256), 2 (sha512)")
    return parser.parse_args()


def compute_hash(func, string):
    """compute hash of string using given hash function"""

    hashfunc = func()
    hashfunc.update(string)
    return hashfunc.hexdigest()


def certfile_to_certobj(filename):
    """convert PEM cert file to cryptography X509 Certificate object

    If the file holds more than one certificate (e.g. a chain), the
    first one is used.
    """

    with open(filename, 'rb') as certfile:
        return x509.load_pem_x509_certificate(certfile.read())


def get_certdata(certobj, sel):
    """given selector, return certificate data in binary (DER) form"""

    if sel == 0:
        certdata = certobj.public_bytes(serialization.Encoding.DER)
    elif sel == 1:
        certdata = certobj.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
    else:
        raise ValueError("selector type %d not recognized" % sel)
    return certdata


def get_hexdata(certfile, selector, matchtype):
    """given matchtype, return hex of certdata or its hash"""

    certobj = certfile_to_certobj(certfile)
    certdata = get_certdata(certobj, selector)

    if matchtype == 0:
        hexdata = certdata.hex()
    elif matchtype == 1:
        hexdata = compute_hash(hashlib.sha256, certdata)
    elif matchtype == 2:
        hexdata = compute_hash(hashlib.sha512, certdata)
    else:
        raise ValueError("matching type %d not recognized" % matchtype)
    return hexdata


def get_rdata(certfile, cusage, selector, matchtype):
    """return presentation format TLSA rdata"""

    hexdata = get_hexdata(certfile, selector, matchtype)
    return "{} {} {} {}".format(cusage, selector, matchtype, hexdata)


if __name__ == '__main__':

    args = process_arguments()
    try:
        print(get_rdata(args.filename,
                        args.usage,
                        args.selector,
                        args.matchtype))
    except (OSError, ValueError, UnsupportedAlgorithm) as error:
        print("tlsa_rdata: {}: {}".format(args.filename, error),
              file=sys.stderr)
        sys.exit(1)
