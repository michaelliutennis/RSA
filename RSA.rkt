;; The first three lines of this file were inserted by DrRacket. They record metadata
;; about the language level of this file in a form that our tools can easily process.
#reader(lib "htdp-intermediate-lambda-reader.ss" "lang")((modname RSA) (read-case-sensitive #t) (teachpacks ()) (htdp-settings #(#t constructor mixed-fraction #f #t none #f () #t)))
(require math/number-theory)
;; Public key: (e,n)
;; Private key: (d,n)
;;**********************************************************
;; SETUP 
#| 1. n=pq
   2. select e, gcd(e,(p-1)(q-1))=1 and 1<e<(p-1)(q-1)
   3. solve ed=1 (mod (p-1)(q-1))|#
;;**********************************************************
;; ENCRYPTION
#| 1. Construct the message, M
   2. C=M^e (mod n)
   3. C is the ciphertext. |#
;;**********************************************************
;; DECRYPTION
#| 1. R=C^d (mod n)
   2. R=M |#
;;**********************************************************
;; SETTINGS
(define n 4800553028740878009195910006384623486057651773569752617429413904872537182025801123677996727189650949)
(define E 4800553028740878009195910006384623486057651773569613854485351446013146000302255858140646425503040637)
(define d 1600184342913626003065303335461541162019217257856537951495117148671048666767418619380215475167680213)
;;**********************************************************
;; SET UP
(define p 65743391152607625913883891176270812035170248078881)
(define q 73019552909851233477297832368994725315131438531429)
(define z (* (- p 1) (- q 1)))
(define solve-e
  (local [(define (solve-e/acc x)
            (cond [(= 1 (gcd x z)) x]
                  [else (solve-e/acc (sub1 x))]))]
    (solve-e/acc (- z 2)))) ;finds a somewhat random e value. Other methods of choosing e are welcome.
(define solve-d
  (local [(define (eea a b c) ;extended Euclidean algorithm
            (local [(define (table x1 x2 y1 y2 r1 r2)
                      (cond [(zero? r2) (list x1 y1)]
                            [else (local [(define quo (quotient r1 r2))
                                          (define new-x (- x1 (* quo x2)))
                                          (define new-y (- y1 (* quo y2)))
                                          (define new-r (- r1 (* quo r2)))]
                                    (table x2 new-x y2 new-y r2 new-r))]))]
              (table 1 0 0 1 a b)))
          (define result-d (second (eea z solve-e 1))) ;You many change solve-e to another choice of e.
          (define (valid-d? d)
            (cond [(and (> d 1) (< d z)) d]
                  [(< d 1) (valid-d? (+ d z))]
                  [else (valid-d? (- d z))]))]
    (valid-d? result-d)))
    
"Your public key is:" (list solve-e (* p q))
"Your private key is:" (list solve-d (* p q))
;;**********************************************************
;; ENCRYPTION AND DECRYPTION
;; encrypt: Str -> Nat
;; decrypt: Nat -> Str
(define (encrypt M)
  (local [(define (encrypt-1 msg)
            (modular-expt msg E n))]
  (encrypt-1 (message->number M))))
(define (decrypt C)
  (local [(define (decrypt-1 cipher)
            (modular-expt cipher d n))
          (define (add0front n)
            (cond
              [(odd? (string-length (number->string n))) (string-append "0" (number->string n))]
              [else (number->string n)]))]
    (number->message (string->number (add0front (decrypt-1 C))))))
;;**********************************************************
(define (number->message M)
  (local [(define (split-by-two n)
            (cond
              [(= n 0) '()]
              [else (append (split-by-two (quotient n 100))
                            (list (remainder n 100)))]))
          (define msg (split-by-two M))
          (define (translate lon)
            (cond [(empty? lon) ""]
                  [(zero? (first lon)) (string-append " " (translate (rest lon)))]
                  [(= 5 (first lon)) (string-append "e" (translate (rest lon)))]
                  [(= 20 (first lon)) (string-append "t" (translate (rest lon)))]
                  [(= 1 (first lon)) (string-append "a" (translate (rest lon)))]
                  [(= 15 (first lon)) (string-append "o" (translate (rest lon)))]
                  [(= 9 (first lon)) (string-append "i" (translate (rest lon)))]
                  [(= 2 (first lon)) (string-append "b" (translate (rest lon)))]
                  [(= 3 (first lon)) (string-append "c" (translate (rest lon)))]
                  [(= 4 (first lon)) (string-append "d" (translate (rest lon)))]
                  [(= 6 (first lon)) (string-append "f" (translate (rest lon)))]
                  [(= 7 (first lon)) (string-append "g" (translate (rest lon)))]
                  [(= 8 (first lon)) (string-append "h" (translate (rest lon)))]
                  [(= 10 (first lon)) (string-append "j" (translate (rest lon)))]
                  [(= 11 (first lon)) (string-append "k" (translate (rest lon)))]
                  [(= 12 (first lon)) (string-append "l" (translate (rest lon)))]
                  [(= 13 (first lon)) (string-append "m" (translate (rest lon)))]
                  [(= 14 (first lon)) (string-append "n" (translate (rest lon)))]
                  [(= 16 (first lon)) (string-append "p" (translate (rest lon)))]
                  [(= 17 (first lon)) (string-append "q" (translate (rest lon)))]
                  [(= 18 (first lon)) (string-append "r" (translate (rest lon)))]
                  [(= 19 (first lon)) (string-append "s" (translate (rest lon)))]
                  [(= 21 (first lon)) (string-append "u" (translate (rest lon)))]
                  [(= 22 (first lon)) (string-append "v" (translate (rest lon)))]
                  [(= 23 (first lon)) (string-append "w" (translate (rest lon)))]
                  [(= 24 (first lon)) (string-append "x" (translate (rest lon)))]
                  [(= 25 (first lon)) (string-append "y" (translate (rest lon)))]
                  [(= 26 (first lon)) (string-append "z" (translate (rest lon)))]
                  [(= 27 (first lon)) (string-append "'" (translate (rest lon)))]
                  [(= 28 (first lon)) (string-append "," (translate (rest lon)))]
                  [(= 29 (first lon)) (string-append "." (translate (rest lon)))]
                  [(= 30 (first lon)) (string-append "!" (translate (rest lon)))]
                  [(= 31 (first lon)) (string-append "(" (translate (rest lon)))]
                  [(= 32 (first lon)) (string-append ")" (translate (rest lon)))]
                  [(= 33 (first lon)) (string-append ":" (translate (rest lon)))]
                  [(= 34 (first lon)) (string-append "?" (translate (rest lon)))]
                  [(= 35 (first lon)) (string-append "A" (translate (rest lon)))]
                  [(= 36 (first lon)) (string-append "B" (translate (rest lon)))]
                  [(= 37 (first lon)) (string-append "C" (translate (rest lon)))]
                  [(= 38 (first lon)) (string-append "D" (translate (rest lon)))]
                  [(= 39 (first lon)) (string-append "E" (translate (rest lon)))]
                  [(= 40 (first lon)) (string-append "F" (translate (rest lon)))]
                  [(= 41 (first lon)) (string-append "G" (translate (rest lon)))]
                  [(= 42 (first lon)) (string-append "H" (translate (rest lon)))]
                  [(= 43 (first lon)) (string-append "I" (translate (rest lon)))]
                  [(= 44 (first lon)) (string-append "J" (translate (rest lon)))]
                  [(= 45 (first lon)) (string-append "K" (translate (rest lon)))]
                  [(= 46 (first lon)) (string-append "L" (translate (rest lon)))]
                  [(= 47 (first lon)) (string-append "M" (translate (rest lon)))]
                  [(= 48 (first lon)) (string-append "N" (translate (rest lon)))]
                  [(= 49 (first lon)) (string-append "O" (translate (rest lon)))]
                  [(= 50 (first lon)) (string-append "P" (translate (rest lon)))]
                  [(= 51 (first lon)) (string-append "Q" (translate (rest lon)))]
                  [(= 52 (first lon)) (string-append "R" (translate (rest lon)))]
                  [(= 53 (first lon)) (string-append "S" (translate (rest lon)))]
                  [(= 54 (first lon)) (string-append "T" (translate (rest lon)))]
                  [(= 55 (first lon)) (string-append "U" (translate (rest lon)))]
                  [(= 56 (first lon)) (string-append "V" (translate (rest lon)))]
                  [(= 57 (first lon)) (string-append "W" (translate (rest lon)))]
                  [(= 58 (first lon)) (string-append "X" (translate (rest lon)))]
                  [(= 59 (first lon)) (string-append "Y" (translate (rest lon)))]
                  [(= 60 (first lon)) (string-append "Z" (translate (rest lon)))]))]
    (translate msg)))
(define (message->number str)
  (local [(define loc (string->list str))
          (define (translate lst)
            (cond [(empty? lst) ""]
                  [(char=? #\space (first lst)) (string-append "00" (translate (rest lst)))]
                  [(char=? #\a (first lst)) (string-append "01" (translate (rest lst)))]
                  [(char=? #\b (first lst)) (string-append "02" (translate (rest lst)))]
                  [(char=? #\c (first lst)) (string-append "03" (translate (rest lst)))]
                  [(char=? #\d (first lst)) (string-append "04" (translate (rest lst)))]
                  [(char=? #\e (first lst)) (string-append "05" (translate (rest lst)))]
                  [(char=? #\f (first lst)) (string-append "06" (translate (rest lst)))]
                  [(char=? #\g (first lst)) (string-append "07" (translate (rest lst)))]
                  [(char=? #\h (first lst)) (string-append "08" (translate (rest lst)))]
                  [(char=? #\i (first lst)) (string-append "09" (translate (rest lst)))]
                  [(char=? #\j (first lst)) (string-append "10" (translate (rest lst)))]
                  [(char=? #\k (first lst)) (string-append "11" (translate (rest lst)))]
                  [(char=? #\l (first lst)) (string-append "12" (translate (rest lst)))]
                  [(char=? #\m (first lst)) (string-append "13" (translate (rest lst)))]
                  [(char=? #\n (first lst)) (string-append "14" (translate (rest lst)))]
                  [(char=? #\o (first lst)) (string-append "15" (translate (rest lst)))]
                  [(char=? #\p (first lst)) (string-append "16" (translate (rest lst)))]
                  [(char=? #\q (first lst)) (string-append "17" (translate (rest lst)))]
                  [(char=? #\r (first lst)) (string-append "18" (translate (rest lst)))]
                  [(char=? #\s (first lst)) (string-append "19" (translate (rest lst)))]
                  [(char=? #\t (first lst)) (string-append "20" (translate (rest lst)))]
                  [(char=? #\u (first lst)) (string-append "21" (translate (rest lst)))]
                  [(char=? #\v (first lst)) (string-append "22" (translate (rest lst)))]
                  [(char=? #\w (first lst)) (string-append "23" (translate (rest lst)))]
                  [(char=? #\x (first lst)) (string-append "24" (translate (rest lst)))]
                  [(char=? #\y (first lst)) (string-append "25" (translate (rest lst)))]
                  [(char=? #\z (first lst)) (string-append "26" (translate (rest lst)))]
                  [(char=? #\A (first lst)) (string-append "35" (translate (rest lst)))]
                  [(char=? #\B (first lst)) (string-append "36" (translate (rest lst)))]
                  [(char=? #\C (first lst)) (string-append "37" (translate (rest lst)))]
                  [(char=? #\D (first lst)) (string-append "38" (translate (rest lst)))]
                  [(char=? #\E (first lst)) (string-append "39" (translate (rest lst)))]
                  [(char=? #\F (first lst)) (string-append "40" (translate (rest lst)))]
                  [(char=? #\G (first lst)) (string-append "41" (translate (rest lst)))]
                  [(char=? #\H (first lst)) (string-append "42" (translate (rest lst)))]
                  [(char=? #\I (first lst)) (string-append "43" (translate (rest lst)))]
                  [(char=? #\J (first lst)) (string-append "44" (translate (rest lst)))]
                  [(char=? #\K (first lst)) (string-append "45" (translate (rest lst)))]
                  [(char=? #\L (first lst)) (string-append "46" (translate (rest lst)))]
                  [(char=? #\M (first lst)) (string-append "47" (translate (rest lst)))]
                  [(char=? #\N (first lst)) (string-append "48" (translate (rest lst)))]
                  [(char=? #\O (first lst)) (string-append "49" (translate (rest lst)))]
                  [(char=? #\P (first lst)) (string-append "50" (translate (rest lst)))]
                  [(char=? #\Q (first lst)) (string-append "51" (translate (rest lst)))]
                  [(char=? #\R (first lst)) (string-append "52" (translate (rest lst)))]
                  [(char=? #\S (first lst)) (string-append "53" (translate (rest lst)))]
                  [(char=? #\T (first lst)) (string-append "54" (translate (rest lst)))]
                  [(char=? #\U (first lst)) (string-append "55" (translate (rest lst)))]
                  [(char=? #\V (first lst)) (string-append "56" (translate (rest lst)))]
                  [(char=? #\W (first lst)) (string-append "57" (translate (rest lst)))]
                  [(char=? #\X (first lst)) (string-append "58" (translate (rest lst)))]
                  [(char=? #\Y (first lst)) (string-append "59" (translate (rest lst)))]
                  [(char=? #\Z (first lst)) (string-append "60" (translate (rest lst)))]
                  [(char=? #\' (first lst)) (string-append "27" (translate (rest lst)))]
                  [(char=? #\, (first lst)) (string-append "28" (translate (rest lst)))]
                  [(char=? #\. (first lst)) (string-append "29" (translate (rest lst)))]
                  [(char=? #\! (first lst)) (string-append "30" (translate (rest lst)))]
                  [(char=? #\( (first lst)) (string-append "31" (translate (rest lst)))]
                  [(char=? #\) (first lst)) (string-append "32" (translate (rest lst)))]
                  [(char=? #\: (first lst)) (string-append "33" (translate (rest lst)))]
                  [(char=? #\? (first lst)) (string-append "34" (translate (rest lst)))]))]
    (string->number (translate loc))))
;;********************************************************************************
