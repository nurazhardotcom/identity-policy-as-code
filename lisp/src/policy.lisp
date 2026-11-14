;;;; policy.lisp --- iam.guard deny-set policy engine (pure ANSI Common Lisp).
;;;;
;;;; This is a line-for-line port of policy/iam_guard.rego, which remains the
;;;; reference specification. The Rego `deny` rule produces a SET of strings;
;;;; this engine reproduces that set (duplicates collapse, order is the sorted
;;;; canonical order used by every emitter and parity vector).
;;;;
;;;; Input model is the ipac-json value model:
;;;;   object -> hash-table (equal), array -> vector, true -> T,
;;;;   false -> :FALSE, null (and therefore a missing key) -> NIL.
;;;;
;;;; Rules (all fail-closed):
;;;;   Rule 1  any role action equal to "*"            -> wildcard action
;;;;   Rule 2  any role resource equal to "*"          -> wildcard resource
;;;;   Rule 3  any inline policy with attached == true -> inline policy
;;;;   Rule 0  absent role_permissions / inline_policies section
;;;;   Rule 0  explicit null role_permissions / inline_policies section

(defpackage #:ipac-policy
  (:use #:cl #:ipac-json)
  (:export #:evaluate
           #:deny-messages
           #:violation?
           #:canonical-messages
           #:decision
           #:*policy-version*))

(in-package #:ipac-policy)

(defparameter *policy-version* "iam.guard/1.0.0 (common-lisp; parity: rego-1.21.0)")

;;; ---------------------------------------------------------------------------
;;; Value access helpers (JSON value model: missing key == explicit null == NIL)
;;; ---------------------------------------------------------------------------

(defun json-object-p (value)
  (hash-table-p value))

(defun object-get (object key)
  "Return the value at KEY in OBJECT, or NIL when absent. Missing and explicit
null are indistinguishable here, exactly like a Rego undefined/null reference."
  (and (hash-table-p object)
       (values (gethash key object))))

(defun object-present-p (object key)
  "True when KEY is a key of OBJECT (even if its value is null)."
  (and (hash-table-p object)
       (nth-value 1 (gethash key object))))

(defun string-value-p (value)
  (stringp value))

(defun string-array-p (value)
  (and (vectorp value) (every #'stringp value)))

;;; ---------------------------------------------------------------------------
;;; Deny rule evaluators. Each returns a list of candidate messages; the
;;; caller unions them into a set.
;;; ---------------------------------------------------------------------------

(defun deny-for-wildcard-actions (input)
  "Rule 1 -- no bare \"*\" action, ever. Service-scoped wildcards (\"ec2:*\")
are intentionally allowed; policy/iam_guard_test.rego pins that behaviour."
  (let ((messages '()))
    (let ((roles (object-get input "role_permissions")))
      (when (vectorp roles)
        (loop for role across roles
              when (string-array-p (object-get role "actions"))
                do (loop for action across (object-get role "actions")
                         when (string= action "*")
                           do (push (format nil "wildcard action granted to role '~a'"
                                            (object-get role "role"))
                                    messages)))))
    (nreverse messages)))

(defun deny-for-wildcard-resources (input)
  "Rule 2 -- no unbounded resource scopes. Only a bare \"*\" is a violation;
ARN-suffix scoping such as \"arn:aws:s3:::bucket/*\" is legitimate."
  (let ((messages '()))
    (let ((roles (object-get input "role_permissions")))
      (when (vectorp roles)
        (loop for role across roles
              when (string-array-p (object-get role "resources"))
                do (loop for resource across (object-get role "resources")
                         when (string= resource "*")
                           do (push (format nil "wildcard resource bound to role '~a'"
                                            (object-get role "role"))
                                    messages)))))
    (nreverse messages)))

(defun deny-for-inline-policies (input)
  "Rule 3 -- identity policies belong in version control. Only
attached == true is a violation; false, null and absent are not."
  (let ((messages '()))
    (let ((policies (object-get input "inline_policies")))
      (when (vectorp policies)
        (loop for policy across policies
              when (eq (object-get policy "attached") t)
                do (push (format nil "inline IAM policy attached to principal '~a'"
                                 (object-get policy "principal"))
                         messages))))
    (nreverse messages)))

(defun deny-for-required-sections (input)
  "Rule 0 -- absent or explicit-null required sections are denials, so a
truncated normalizer can never read as clean. An explicitly empty array is
valid and produces nothing."
  (let ((messages '()))
    (dolist (section (list "role_permissions" "inline_policies"))
      (if (object-present-p input section)
          (when (null (object-get input section))
            (push (format nil "input section '~a' is null" section) messages))
          (push (format nil "input missing required section '~a'" section) messages)))
    (nreverse messages)))

;;; ---------------------------------------------------------------------------
;;; Public API
;;; ---------------------------------------------------------------------------

(defun canonical-messages (messages)
  "Sort and de-duplicate MESSAGES the way Rego's set value does: identical
findings collapse to one, distinct subjects stay distinct."
  (let ((sorted (sort (copy-list messages) #'string<))
        (previous nil)
        (result '()))
    (dolist (message sorted (nreverse result))
      (unless (and previous (string= previous message))
        (push message result))
      (setf previous message))))

(defun deny-messages (input)
  "Evaluate the deny set for INPUT. Returns a canonical (sorted, unique)
list of strings. A non-object input denies both required sections."
  (let ((document (if (json-object-p input) input (make-hash-table :test 'equal))))
    (canonical-messages
     (append (deny-for-wildcard-actions document)
             (deny-for-wildcard-resources document)
             (deny-for-inline-policies document)
             (deny-for-required-sections document)))))

(defun violation? (input)
  (not (null (deny-messages input))))

(defun decision (input)
  "Return an association list describing the verdict:
\((:allowed . BOOL) (:violations . LIST) (:policy . VERSION))."
  (let ((messages (deny-messages input)))
    (list (cons :allowed (null messages))
          (cons :violations messages)
          (cons :policy *policy-version*))))

(defun evaluate (input)
  "Alias for DENY-MESSAGES, named after the Rego entrypoint iam/guard/deny."
  (deny-messages input))
