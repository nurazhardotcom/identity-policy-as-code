;;;; framework.lisp --- plain ANSI CL test framework (no Rove, no FiveAM).
;;;;
;;;; A zero-dependency subset of `deftest`/`is`/`signals` with counted
;;;; assertions, so a regression shows up as a number rather than a silent
;;;; pass. Each suite is a DEFTEST form; RUN-ALL-TESTS returns the failing
;;;; assertion count.

(defpackage #:identity-policy-as-code/tests
  (:use #:cl)
  (:shadow #:is #:is-not)
  (:export #:deftest
           #:is
           #:is-not
           #:signals
           #:run-all-tests
           #:*root*
           #:root-path
           #:fixture-path
           #:fixture-json
           #:vector-document
           #:suites
           #:output-of))

(in-package #:identity-policy-as-code/tests)

;;; ---------------------------------------------------------------------------
;;; Roots and file helpers
;;; ---------------------------------------------------------------------------

(defparameter *root*
  (uiop:pathname-parent-directory-pathname
   (asdf:system-source-directory "identity-policy-as-code"))
  "Repository root: parent of the ASDF system directory (lisp/), so tests
work both from the source tree and from cached fasls.")

(defun root-path (&rest components)
  "Merge COMPONENTS under the repository root (name components are files)."
  (let ((path *root*))
    (loop for (component . rest) on components
          do (setf path (merge-pathnames
                         (if rest
                             (uiop:ensure-directory-pathname component)
                             (pathname component))
                         path)))
    path))

(defun fixture-path (name)
  (root-path "fixtures" name))

(defun file-contents (path)
  (uiop:read-file-string path :external-format :utf-8))

(defun fixture-json (name)
  (ipac-json:parse
   (file-contents
    (fixture-path
     (let ((prefix "fixtures/"))
       (if (and (>= (length name) (length prefix))
                (string= name prefix :end1 (length prefix)))
           (subseq name (length prefix))
           name))))))

(defun vector-document ()
  (ipac-json:parse (file-contents (root-path "tests" "parity-vectors.json"))))

;;; ---------------------------------------------------------------------------
;;; Assertion machinery
;;; ---------------------------------------------------------------------------

(defparameter *pass-count* 0)
(defparameter *fail-count* 0)
(defparameter *suites* '())
(defparameter *reported-suite* "suite")

(defun report-failure (name detail)
  (incf *fail-count*)
  ;; Full detail goes to *trace-output* so generic `is` helpers stay quiet;
  ;; ASDF's test-op surfaces *standard-output* only.
  (format *trace-output* "~&FAIL ~a~&  ~a~&" name detail))

(defmacro is (form &optional label)
  "Assert that FORM is true. LABEL, when given, is the failure description."
  `(if ,form
       (incf *pass-count*)
       (report-failure *reported-suite*
                       (format nil "~a: expected a true value"
                               ,(if label label (princ-to-string form))))))

(defmacro is-not (form &optional label)
  "Assert that FORM is false (NIL)."
  `(is (not ,form) ,(if label label (format nil "(not ~a)" form))))

(defmacro signals (condition-class form &optional label)
  "Assert that FORM signals a condition of CONDITION-CLASS or a subtype."
  `(handler-case (progn ,form
                        (report-failure ,(if label label (princ-to-string form))
                                        "expected a signaled condition"))
     (,condition-class () (incf *pass-count*))
     (condition (condition)
       (report-failure *reported-suite*
                       (format nil "~a: expected ~s, got ~a"
                               ,(if label label (princ-to-string form))
                               ',condition-class condition)))))

(defmacro deftest (name &body body)
  "Define test suite NAME and register it for RUN-ALL-TESTS."
  (let ((runner (intern (format nil "RUN-~a" (string-upcase (string name)))
                        :identity-policy-as-code/tests)))
    `(progn
       (defun ,runner ()
         (let ((before *fail-count*))
           (let ((*reported-suite* ,(string name)))
             ,@body)
           (let ((failed (- *fail-count* before)))
             (format t "~a ~a~%" (if (zerop failed) "OK  " "FAIL") ,(string name))
             failed)))
       (pushnew ',runner *suites*))))

(defun run-all-tests ()
  "Run every registered suite; return the failing-assertion count."
  (setf *pass-count* 0
        *fail-count* 0)
  ;; Suites register themselves at load time; PUSHNEW keeps the newest first,
  ;; so reverse to recover file/load order.
  (dolist (runner (reverse *suites*))
    (funcall runner))
  (format t "~&~d passed, ~d failed (~d suites)~%"
          *pass-count* *fail-count* (length *suites*))
  *fail-count*)

(eval-when (:load-toplevel :execute)
  (setf *suites* '()))

;;; ---------------------------------------------------------------------------
;;; Convenience: capture stdout/stderr of a thunk
;;; ---------------------------------------------------------------------------

(defun output-of (thunk)
  "Run THUNK, returning (values STDOUT STDERR)."
  (let ((out (make-string-output-stream :element-type 'character))
        (err (make-string-output-stream :element-type 'character)))
    (let ((*standard-output* out)
          (*error-output* err)
          (*trace-output* out))
      (funcall thunk))
    (values (get-output-stream-string out)
            (get-output-stream-string err))))
