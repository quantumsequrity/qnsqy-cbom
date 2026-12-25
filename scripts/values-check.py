#!/usr/bin/env python3
"""values-check.py: what a name stands for, asked of the languages themselves.

    values-check.py make FOLDER
        writes FOLDER/<language>/names.* and FOLDER/<language>.said, and prints
        each language with the name of its file, or "-" where it is not here
    values-check.py compare PROGRAM SAID CBOM
        holds a scan of one of the programs to what the program itself said

Each program calls hash functions by names that have several values in its
file: a constant, a local variable, an argument, a loop, the field of an
object. It is run and says, for each line with a call, which hash that was. A
scan may say of such a line that the hash is chosen at run time. Where it names
a hash, it has to be this one alone, and in a line with the word "settled" it
has to name it. A line of which nothing is said is a failure as well.

Only hash functions are called, on no data. Nothing here makes a key.
"""
import json
import os
import subprocess
import sys

NAMES = {"128": "MD5", "160": "SHA-1", "256": "SHA-256"}
OPEN = "Unknown (chosen at run time)"

PYTHON = '''import hashlib
import sys

ALG = "md5"


class Other:
    ALG = "sha1"


class Own:
    ALG = "sha256"

    def of_the_class(self):
        say(hashlib.new(self.ALG))

    def of_the_file(self):
        say(hashlib.new(ALG))  # settled


class Below(Own):
    ALG = "sha1"


class Alone:
    def __init__(self):
        self.alg = "sha1"

    def of_the_class(self):
        say(hashlib.new(self.alg))  # settled


def say(made):
    print(sys._getframe(1).f_lineno, made.digest_size * 8)


def argument(ALG):
    say(hashlib.new(ALG))


def own():
    ALG = "sha1"
    say(hashlib.new(ALG))  # settled


def loop():
    for ALG in ("sha1", "sha256"):
        say(hashlib.new(ALG))


def second(more):
    ALG = "sha1"
    if more:
        ALG = "sha256"
    say(hashlib.new(ALG))


def put_together():
    ALG = "sha"
    ALG += "1"
    say(hashlib.new(ALG))


def opened():
    alg = "md5"
    with Name("sha1") as alg:
        say(hashlib.new(alg))


class Name:
    def __init__(self, name):
        self.name = name

    def __enter__(self):
        return self.name

    def __exit__(self, *_):
        pass


say(hashlib.new(ALG))  # settled
say(hashlib.new(Other.ALG))
other = Other()
other.ALG = "sha256"
say(hashlib.new(other.ALG))
Own().of_the_class()
Below().of_the_class()
Alone().of_the_class()
Own().of_the_file()
argument("sha256")
own()
loop()
second(True)
put_together()
opened()
'''

NODE = '''const crypto = require('crypto');
const line = () => /:(\\d+):\\d+\\)?$/.exec(new Error().stack.split('\\n')[3])[1];
const say = (made) => console.log(line(), made.digest('hex').length * 4);

const alg = 'md5';
const config = { alg: 'sha1' };

say(crypto.createHash(alg)); // settled
say(crypto.createHash(config.alg));

const argument = (alg) => { say(crypto.createHash(alg)); };
function own() {
  const alg = 'sha1';
  say(crypto.createHash(alg)); // settled
}
function block() {
  { const alg = 'sha1'; void alg; }
  say(crypto.createHash(alg)); // settled
}
function pattern({ alg }) {
  say(crypto.createHash(alg));
}
function second() {
  let alg = 'sha1';
  [alg] = ['sha256'];
  say(crypto.createHash(alg));
}
class Own {
  constructor() { this.alg = 'sha256'; }
  field() {
    say(crypto.createHash(this.alg));
  }
  plain() {
    say(crypto.createHash(alg)); // settled
  }
}
class Below extends Own {
  constructor() { super(); this.alg = 'sha1'; }
}
class Alone {
  constructor() { this.alg = 'sha1'; }
  field() {
    say(crypto.createHash(this.alg)); // settled
  }
}
for (const alg of ['sha1', 'sha256']) {
  say(crypto.createHash(alg));
}
argument('sha256');
own();
block();
pattern({ alg: 'sha1' });
second();
new Own().field();
new Below().field();
new Alone().field();
new Own().plain();
'''

PERL = '''use strict;
use warnings;
use Digest;

sub say_it { my ($made) = @_; print((caller)[2], ' ', 4 * length($made->hexdigest), "\\n"); }

my $alg = 'MD5';
my $other = { alg => 'SHA-1' };

say_it(Digest->new($alg)); # settled
say_it(Digest->new($other->{alg}));

sub argument {
  my ($alg) = @_;
  say_it(Digest->new($alg));
}
sub own {
  my $alg = 'SHA-1';
  say_it(Digest->new($alg)); # settled
}
sub second {
  my $alg = 'SHA-1';
  $alg = 'SHA-256' if $_[0];
  say_it(Digest->new($alg));
}
foreach my $alg ('SHA-1', 'SHA-256') {
  say_it(Digest->new($alg));
}
argument('SHA-256');
own();
second(1);
'''

RUBY = '''require 'openssl'

ALG = 'md5'
module Other
  ALG = 'sha1'
end

def say(made)
  puts "#{caller_locations(1, 1).first.lineno} #{made.digest_length * 8}"
end

def argument(alg)
  say(OpenSSL::Digest.new(alg))
end

def own
  alg = 'sha256'
  say(OpenSSL::Digest.new(alg)) # settled
end

def second(more)
  alg = 'sha1'
  alg = 'sha256' if more
  say(OpenSSL::Digest.new(alg))
end

class Own
  def initialize
    @alg = 'sha1'
  end

  def field
    say(OpenSSL::Digest.new(@alg))
  end
end

class Below < Own
  def initialize
    @alg = 'md5'
  end
end

class Alone
  def initialize
    @alg = 'sha256'
  end

  def field
    say(OpenSSL::Digest.new(@alg)) # settled
  end
end

alg = 'sha1'
say(OpenSSL::Digest.new(ALG)) # settled
say(OpenSSL::Digest.new(Other::ALG)) # settled
say(OpenSSL::Digest.new(alg)) # settled
%w[md5 sha256].each { |alg| say(OpenSSL::Digest.new(alg)) }
argument('md5')
own
second(true)
Own.new.field
Below.new.field
Alone.new.field
'''

PROGRAMS = {
    "python3": ("names.py", PYTHON, [sys.executable, "-I"]),
    "node": ("names.js", NODE, ["node"]),
    "perl": ("names.pl", PERL, ["perl"]),
    "ruby": ("names.rb", RUBY, ["ruby"]),
}


def make(folder):
    for language, (name, text, command) in PROGRAMS.items():
        place = os.path.join(folder, language)
        os.makedirs(place, exist_ok=True)
        path = os.path.join(place, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        try:
            run = subprocess.run([*command, path], capture_output=True, timeout=60, text=True)
        except (OSError, subprocess.TimeoutExpired):
            run = None
        if run is None or run.returncode != 0 or not run.stdout:
            print(language, "-")
            continue
        with open(os.path.join(folder, language + ".said"), "w", encoding="utf-8") as handle:
            handle.write(run.stdout)
        print(language, name)


def compare(program, said, cbom):
    with open(program, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    truth = {}
    with open(said, encoding="utf-8") as handle:
        for one in handle:
            line, bits = one.split()
            truth.setdefault(int(line), set()).add(NAMES[bits])
    found = {}
    with open(cbom, encoding="utf-8") as handle:
        for part in json.load(handle).get("components", []):
            for at in part.get("evidence", {}).get("occurrences", []):
                found.setdefault(at.get("line"), set()).add(part["name"])
    # Every line with a call has to be asked, or the check shows less than it says.
    wrong = [] if len(truth) > 5 else ["too few lines were asked"]
    for line, hashes in sorted(truth.items()):
        here = found.get(line, set())
        named = here - {OPEN}
        settled = "settled" in lines[line - 1]
        if not here or (named and named != hashes) or (settled and named != hashes):
            wrong.append(f"line {line}: {sorted(hashes)} is right, {sorted(here)} was said")
    print("\n".join(wrong) or f"{len(truth)} lines agree")
    return 1 if wrong else 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "make":
        make(sys.argv[2])
    elif len(sys.argv) == 5 and sys.argv[1] == "compare":
        sys.exit(compare(*sys.argv[2:5]))
    else:
        sys.exit(__doc__)
