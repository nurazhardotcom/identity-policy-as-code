;;;; json-tests.lisp --- parser/encoder unit tests.

(in-package #:identity-policy-as-code/tests)

(deftest json-roundtrip-scalars
  (is (eq (ipac-json:parse "true") t))
  (is (eq (ipac-json:parse "false") :false))
  (is (null (ipac-json:parse "null")))
  (is (eql (ipac-json:parse "0") 0))
  (is (eql (ipac-json:parse "-42") -42))
  (is (eql (ipac-json:parse "1234567890123456789") 1234567890123456789))
  (is (string= (ipac-json:parse "\"hello\"") "hello"))
  (is (string= (ipac-json:stringify "a\"b") "\"a\\\"b\"")))

(deftest json-number-grammar
  ;; 'E' must not be consumed as a Lisp read-macro character.
  (is (= (ipac-json:parse "1e3") 1000d0))
  (is (= (ipac-json:parse "1E3") 1000d0))
  (is (= (ipac-json:parse "1.5e-2") 0.015d0))
  (is (= (ipac-json:parse "-2.5E+1") -25d0))
  (signals ipac-json:json-error (ipac-json:parse "1e"))
  (signals ipac-json:json-error (ipac-json:parse "--1")))

(deftest json-empty-array-is-distinct-from-null
  (let ((value (ipac-json:parse "[]")))
    (is (vectorp value))
    (is (zerop (length value))))
  (is (null (ipac-json:parse "null")))
  (is (string= (ipac-json:stringify #()) "[]"))
  (is (string= (ipac-json:stringify nil) "null")))

(deftest json-object-access
  (let ((object (ipac-json:parse "{\"a\":1,\"b\":null}")))
    (is (eql (gethash "a" object) 1))
    (is (nth-value 1 (gethash "b" object)))
    (is (null (gethash "b" object)))
    (is-not (nth-value 1 (gethash "c" object)))))

(deftest json-string-escapes
  (is (string= (ipac-json:parse "\"a\\nb\\tc\"") (format nil "a~%b~ac" #\Tab)))
  (is (string= (ipac-json:parse "\"\\u00e9\"") "é"))
  ;; Surrogate pair for U+1F600.
  (is (string= (ipac-json:parse "\"\\ud83d\\ude00\"") (string (code-char #x1F600))))
  ;; Broken escapes and truncated escapes are parse errors, never NIL.
  (signals ipac-json:json-error (ipac-json:parse "\"\\u00\""))
  (signals ipac-json:json-error (ipac-json:parse "\"\\x\""))
  (signals ipac-json:json-error (ipac-json:parse "\"abc")))

(deftest json-rejects-malformed-documents
  (signals ipac-json:json-error (ipac-json:parse ""))
  (signals ipac-json:json-error (ipac-json:parse "not-json"))
  (signals ipac-json:json-error (ipac-json:parse "{} {}"))
  (signals ipac-json:json-error (ipac-json:parse "{"))
  (signals ipac-json:json-error (ipac-json:parse "[1,]")))

(deftest json-stringify-is-deterministic-and-key-sorted
  (let ((keys (list "z" "a" "m")))
    (dolist (permutation (list keys (reverse keys) (cons "m" (remove "m" keys))))
      (let ((object (make-hash-table :test 'equal)))
        (dolist (key permutation)
          (setf (gethash key object) key))
        (is (string= (ipac-json:stringify object) "{\"a\":\"a\",\"m\":\"m\",\"z\":\"z\"}"))))))

(deftest json-roundtrip-object
  ;; Keys are emitted in sorted order, so the canonical text is the sorted one.
  (let* ((text "{\"role_permissions\":[{\"role\":\"x\",\"actions\":[\"*\"],\"resources\":[]}],\"inline_policies\":[]}")
         (canonical (ipac-json:stringify (ipac-json:parse text))))
    (is (string= canonical
                 (concatenate 'string
                              "{\"inline_policies\":[],\"role_permissions\":["
                              "{\"actions\":[\"*\"],\"resources\":[],\"role\":\"x\"}]}")))
    (is (string= (ipac-json:stringify (ipac-json:parse canonical)) canonical))))
