;;;; report.lisp --- deterministic report emitters.
;;;;
;;;; Two output formats share one decision record:
;;;;   :json   compact, key-sorted JSON (ipac-json never reorders)
;;;;   :sexp   a stable, sorted s-expression document
;;;;
;;;; Report shape (identical in both formats):
;;;;   {
;;;;     "allowed":   bool,
;;;;     "denied":    bool,            ; inverse of allowed, explicit for gates
;;;;     "policy":    "iam.guard/1.0.0 (common-lisp; parity: rego-1.21.0)",
;;;;     "source":    "<input path or stdin>",
;;;;     "violations": ["...", ...]    ; canonical sorted deny set
;;;;   }
;;;;
;;;; The observability report used by `verify` adds a "vectors" array whose
;;;; entries are {"id","status","expected","actual"} in file order, plus
;;;; "summary" counters. No hash-table iteration order ever reaches stdout.

(defpackage #:ipac-report
  (:use #:cl #:ipac-json)
  (:export #:decision-object
           #:report-string
           #:emit-report
           #:vector-report-object))

(in-package #:ipac-report)

;;; SBCL compiles each file as one unit, so a callee defined later in this file
;;; is treated as returning the last form's type at earlier call sites. Declare
;;; the real argument types up front (both are defuns below) so the compiler
;;; cannot narrow call sites to the wrong type.
(declaim (ftype (function (string stream) t) sexp-escape-string))
(declaim (ftype (function (t stream) t) write-sexp-value))

(defun make-object (&rest pairs)
  "Build a JSON object from (KEY VALUE ...) pairs."
  (let ((object (make-hash-table :test 'equal)))
    (loop for (key value) on pairs by #'cddr
          do (setf (gethash key object) value))
    object))

(defun string->json-array (strings)
  (coerce (copy-list strings) 'vector))

(defun decision-object (messages &key (source "stdin"))
  "Build the report object for a canonical MESSAGES list."
  (make-object "allowed" (if (null messages) t :false)
               "denied" (if (null messages) :false t)
               "policy" ipac-policy:*policy-version*
               "source" source
               "violations" (string->json-array (ipac-policy:canonical-messages (copy-list messages)))))

;;; ---------------------------------------------------------------------------
;;; S-expression rendering
;;; ---------------------------------------------------------------------------

(defun sexp-escape-string (string stream)
  (write-char #\" stream)
  (loop for character across string
        do (case character
             (#\" (write-string "\\\"" stream))
             (#\\ (write-string "\\\\" stream))
             (#\Newline (write-string "\\n" stream))
             (#\Tab (write-string "\\t" stream))
             (#\Return (write-string "\\r" stream))
             (t (write-char character stream))))
  (write-char #\" stream)
  nil)

(defun write-sexp-value (value stream)
  "Write VALUE as a canonical s-expression: objects become sorted
((\"key\" . value) ...) alists, arrays become (value ...) lists."
  (cond ((hash-table-p value)
         (write-char #\( stream)
         (let ((first t)
               (keys '()))
           (maphash (lambda (key item)
                      (declare (ignore item))
                      (push key keys))
                    value)
           (dolist (key (sort keys #'string<))
             (if first (setf first nil) (write-char #\Space stream))
             (write-char #\( stream)
             (sexp-escape-string key stream)
             (write-string " . " stream)
             (write-sexp-value (gethash key value) stream)
             (write-char #\) stream)))
         (write-char #\) stream))
        ((and (vectorp value) (not (stringp value)))
         (write-char #\( stream)
         (loop for index from 0 below (length value)
               do (when (plusp index) (write-char #\Space stream))
                  (write-sexp-value (aref value index) stream))
         (write-char #\) stream))
        ((eq value t) (write-string "t" stream))
        ((eq value :false) (write-string "nil" stream))
        ((null value) (write-string "null" stream))
        ((stringp value) (sexp-escape-string value stream))
        ((integerp value) (format stream "~d" value))
        ((numberp value) (format stream "~g" value))
        (t (write-string (princ-to-string value) stream)))
  nil)

(defun report-string (object &key (format :json))
  ;; NOTE: the keyword is named FORMAT for the CLI, so it shadows the FORMAT
  ;; function inside this definition; the writer helpers are separate
  ;; functions and are unaffected.
  (ecase format
    (:json (ipac-json:stringify object))
    (:sexp (with-output-to-string (stream)
             (write-sexp-value object stream)))))

(defun emit-report (object &key (format :json) (stream *standard-output*))
  "Write OBJECT followed by a newline; the only place reports reach a stream."
  (write-string (report-string object :format format) stream)
  (terpri stream)
  (finish-output stream)
  object)

;;; ---------------------------------------------------------------------------
;;; Parity-vector verification report
;;; ---------------------------------------------------------------------------

(defun vector-report-object (results &key (source "tests/parity-vectors.json"))
  "RESULTS is a list of plists (:id :expected :actual :status)."
  (let ((entries '())
        (passed 0)
        (failed 0))
    (dolist (result results)
      (let ((status (getf result :status)))
        (if (eq status :pass) (incf passed) (incf failed))
        (push (make-object "id" (getf result :id)
                           "status" (string-downcase (symbol-name status))
                           "expected" (string->json-array (getf result :expected))
                           "actual" (string->json-array (getf result :actual)))
              entries)))
    (make-object "allowed" (if (zerop failed) t :false)
                 "denied" (if (zerop failed) :false t)
                 "policy" ipac-policy:*policy-version*
                 "source" source
                 "violations" (string->json-array '())
                 "vectors" (coerce (nreverse entries) 'vector)
                 "summary" (make-object "total" (+ passed failed)
                                        "passed" passed
                                        "failed" failed))))
