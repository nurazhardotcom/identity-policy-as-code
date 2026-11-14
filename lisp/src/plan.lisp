;;;; plan.lisp --- Terraform plan JSON normalizer.
;;;;
;;;; Two input shapes are accepted, with identical fail-closed semantics:
;;;;
;;;;   1. The full normalized contract:
;;;;        { role_permissions: [...], inline_policies: [...] }
;;;;      A present section key is significant even when its value is null.
;;;;
;;;;   2. The single-request convenience shape:
;;;;        { role: "...", actions: [...], resources: [...] }
;;;;        { principal: "...", inline_attached: BOOL }
;;;;      An empty or incomplete convenience object becomes explicit null
;;;;      sections (never a clean role with nil actions/resources).
;;;;
;;;; Output is always a fresh object holding exactly the two contract keys.

(defpackage #:ipac-plan
  (:use #:cl #:ipac-json)
  (:export #:normalize
           #:normalize-file
           #:null-contract
           #:value->association-list
           #:association-list->value))

(in-package #:ipac-plan)

(defparameter +role-keys+ '("role" "actions" "resources"))
(defparameter +inline-keys+ '("principal" "inline_attached"))

(defun any-key-p (object keys)
  (some (lambda (key) (nth-value 1 (gethash key object))) keys))

(defun lookup (object key &optional default)
  (multiple-value-bind (value present) (gethash key object)
    (if present value default)))

(defun string-array-p (value)
  (and (vectorp value) (every #'stringp value)))

(defun boolean-p (value)
  (or (eq value t) (eq value :false)))

(defun make-string-array (items)
  (coerce items 'vector))

(defun null-contract ()
  "The explicit fail-closed contract: both required sections are null."
  (let ((contract (make-hash-table :test 'equal)))
    (setf (gethash "role_permissions" contract) nil
          (gethash "inline_policies" contract) nil)
    contract))

(defun contract (role-permissions inline-policies)
  (let ((result (make-hash-table :test 'equal)))
    (setf (gethash "role_permissions" result) role-permissions
          (gethash "inline_policies" result) inline-policies)
    result))

(defun make-object-from-pairs (pairs)
  "Build a JSON object from (KEY . VALUE) pairs."
  (let ((object (make-hash-table :test 'equal)))
    (dolist (pair pairs object)
      (setf (gethash (car pair) object) (cdr pair)))))

(defun normalize-convenience (body)
  (let* ((role-fields-p (any-key-p body +role-keys+))
         (inline-fields-p (any-key-p body +inline-keys+))
         (role-valid-p
           (or (not role-fields-p)
               (and (stringp (lookup body "role"))
                    (string-array-p (lookup body "actions"))
                    (string-array-p (lookup body "resources")))))
         (inline-valid-p
           (and (or (not inline-fields-p)
                    (boolean-p (lookup body "inline_attached")))
                (or (not (nth-value 1 (gethash "principal" body)))
                    (stringp (lookup body "principal"))))))
    (cond ((not (or role-fields-p inline-fields-p))
           ;; No recognized evidence at all is malformed, not a clean role.
           (null-contract))
          ((not (and role-valid-p inline-valid-p))
           ;; Preserve fail-closed semantics for malformed convenience fields
           ;; rather than manufacturing empty or nil role permissions.
           (null-contract))
          (t
           (contract
            (if role-fields-p
                (vector (make-object-from-pairs
                         (list (cons "role" (lookup body "role"))
                               (cons "actions" (lookup body "actions"))
                               (cons "resources" (lookup body "resources")))))
                (make-string-array '()))
            (if inline-fields-p
                (vector (make-object-from-pairs
                         (list (cons "principal" (lookup body "principal" "unknown"))
                               (cons "attached" (lookup body "inline_attached")))))
                (make-string-array '())))))))

(defun normalize (body)
  "Normalize the full input contract or the single-request convenience shape.
Non-object input normalizes to the explicit null contract (fail closed).
An empty object is returned unchanged so absent sections read as missing,
exactly like Rego; a non-empty object with no recognized keys fails closed
to the null contract."
  (cond ((not (hash-table-p body)) (null-contract))
        ((zerop (hash-table-count body)) body)
        ((or (nth-value 1 (gethash "role_permissions" body))
             (nth-value 1 (gethash "inline_policies" body)))
         ;; Keep the full contract untouched, including null sections.
         body)
        ((any-key-p body (append +role-keys+ +inline-keys+))
         (normalize-convenience body))
        (t body)))

(defun normalize-file (path)
  "Parse and normalize the JSON document at PATH. Parse failures signal
IPAC-JSON:JSON-ERROR; callers decide whether that is a usage error."
  (normalize (ipac-json:parse-file path)))

;;; ---------------------------------------------------------------------------
;;; Conversion helpers for the S-expression emitter
;;; ---------------------------------------------------------------------------

(defun value->association-list (value)
  "Convert a JSON value tree into plain Lisp data for S-expression output:
objects become sorted alists of (\"key\" . value), arrays become lists and
booleans stay T / :FALSE. Used only for display, never for decisions."
  (cond ((hash-table-p value)
         (let ((pairs '()))
           (maphash (lambda (key item)
                      (push (cons key (value->association-list item)) pairs))
                    value)
           (sort pairs #'string< :key #'car)))
        ((vectorp value)
         (loop for item across value collect (value->association-list item)))
        (t value)))

(defun association-list->value (alist)
  "Inverse of VALUE->ASSOCIATION-LIST, for round-trip tests."
  (cond ((and (consp alist) (consp (car alist)))
         (let ((object (make-hash-table :test 'equal)))
           (dolist (pair alist object)
             (setf (gethash (car pair) object) (association-list->value (cdr pair))))))
        ;; NIL is JSON null, not an empty list (an empty list is #()).
        ((null alist) nil)
        ((consp alist)
         (coerce (mapcar #'association-list->value alist) 'vector))
        (t alist)))
