# RSA
The program can generate a pair of public and private keys, and encrypt an English message into a number, as well as decrypt a number into an English message.

To generate a pair of public and private keys:
1. Enter a large prime for p on line 26.
2. Enter a large prime for q on line 26.
3. Hit run.

To encrypt a message: 
1. Use (encrypt "M"), where M is your message in English.

To decrppt a message: 
1. Use (decrypt C), where C is the cipher text (it should be a number).

Note: Decrypt only works if the message is encrypted using this program.
Also, because this program works by translating each character into a distinct 2 digit number, 
decrypt will only work properly if the the translated message is smaller than n.
