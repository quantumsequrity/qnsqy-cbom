"""Functions of its own with the names of a library."""


def md5(data):
    return data


class DES:
    @staticmethod
    def new(key):
        return key


def sha1(data):
    return md5(data)


print(md5(b"x"), sha1(b"y"), DES.new(b"z"))
text = '''
hashlib.md5(x)
'''
