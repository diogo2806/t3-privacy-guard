package br.com.privacyguard.api;

import br.com.privacyguard.audit.AuditIntegrityException;
import br.com.privacyguard.domain.InvalidRequestException;
import br.com.privacyguard.integration.AiProviderUnavailableException;
import br.com.privacyguard.integration.InvalidAgentProposalException;
import br.com.privacyguard.integration.PolicyAdministrationException;
import br.com.privacyguard.integration.SensitivePromptRejectedException;
import br.com.privacyguard.integration.TrustRuntimeUnavailableException;
import br.com.privacyguard.observability.SafeErrorLog;
import br.com.privacyguard.privacy.UnsafeIncidentContentException;
import br.com.privacyguard.security.TooManyLoginAttemptsException;
import br.com.privacyguard.service.*;
import java.net.URI;
import org.hibernate.exception.ConstraintViolationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.*;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

@RestControllerAdvice
public class ApiExceptionHandler {
    private static final Logger LOG = LoggerFactory.getLogger(ApiExceptionHandler.class);

    @ExceptionHandler(IncidentNotFoundException.class)
    ResponseEntity<ProblemDetail> notFound(IncidentNotFoundException ex) { return problem(HttpStatus.NOT_FOUND, "Resource not found", ex.getMessage()); }

    @ExceptionHandler(ConflictException.class)
    ResponseEntity<ProblemDetail> conflict(ConflictException ex) { return problem(HttpStatus.CONFLICT, "Request conflict", ex.getMessage()); }

    @ExceptionHandler(ExternalIncidentExpiredException.class)
    ResponseEntity<ProblemDetail> expiredExternalIncident(ExternalIncidentExpiredException ex) {
        return problem(HttpStatus.GONE, "External event id expired", ex.getMessage());
    }

    @ExceptionHandler(AuditIntegrityException.class)
    ResponseEntity<ProblemDetail> auditIntegrity(AuditIntegrityException ex) {
        return problem(HttpStatus.CONFLICT, "Audit integrity check failed", "Local audit history is not verifiable. Protected changes are blocked until the integrity failure is investigated.");
    }

    @ExceptionHandler(PolicyDeniedException.class)
    ResponseEntity<ProblemDetail> denied(PolicyDeniedException ex) { return problem(HttpStatus.FORBIDDEN, "Policy denied remediation", ex.getMessage()); }

    @ExceptionHandler(AuthenticationException.class)
    ResponseEntity<ProblemDetail> authentication(AuthenticationException ex) { return problem(HttpStatus.UNAUTHORIZED, "Authentication failed", "Invalid operator credentials."); }

    @ExceptionHandler(TooManyLoginAttemptsException.class)
    ResponseEntity<ProblemDetail> loginRateLimited(TooManyLoginAttemptsException ex) {
        ProblemDetail body = problemBody(HttpStatus.TOO_MANY_REQUESTS, "Sign-in temporarily limited", "Too many failed attempts. Try again after the cooldown.");
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
            .header(HttpHeaders.RETRY_AFTER, Long.toString(ex.retryAfterSeconds()))
            .body(body);
    }

    @ExceptionHandler(SensitivePromptRejectedException.class)
    ResponseEntity<ProblemDetail> sensitivePrompt(SensitivePromptRejectedException ex) {
        return problem(HttpStatus.UNPROCESSABLE_ENTITY, "Sensitive prompt rejected", "Remove literal private values and use an approved logical reference such as verified email instead.");
    }

    @ExceptionHandler(UnsafeIncidentContentException.class)
    ResponseEntity<ProblemDetail> unsafeIncident(UnsafeIncidentContentException ex) {
        return problem(HttpStatus.UNPROCESSABLE_ENTITY, "Incident content rejected", "This content could not be stored safely. Remove literal personal data, credentials, tokens or secrets and retry with operational metadata only.");
    }

    @ExceptionHandler(TrustRuntimeUnavailableException.class)
    ResponseEntity<ProblemDetail> trustRuntime(TrustRuntimeUnavailableException ex) { return problem(HttpStatus.SERVICE_UNAVAILABLE, "Trust runtime unavailable", "The action was not authorized because Guard runtime could not complete the check."); }

    @ExceptionHandler(AiProviderUnavailableException.class)
    ResponseEntity<ProblemDetail> aiProvider(AiProviderUnavailableException ex) { return problem(HttpStatus.SERVICE_UNAVAILABLE, "AI agent unavailable", "The AI agent provider is not configured or did not answer. No action was proposed."); }

    @ExceptionHandler(InvalidAgentProposalException.class)
    ResponseEntity<ProblemDetail> invalidProposal(InvalidAgentProposalException ex) {
        String detail = ex.reason() == null
            ? "The AI agent returned an invalid or unsafe structured proposal. Nothing was stored or evaluated."
            : "The AI agent returned a proposal that cannot be accepted: " + ex.reason() + ". Nothing was stored or evaluated.";
        return problem(HttpStatus.UNPROCESSABLE_ENTITY, "Invalid agent proposal", detail);
    }

    @ExceptionHandler(PolicyAdministrationException.class)
    ResponseEntity<ProblemDetail> policyAdministration(PolicyAdministrationException ex) {
        HttpStatus status = switch (ex.kind()) {
            case UNAVAILABLE, CONFLICT -> HttpStatus.CONFLICT;
            case NOT_FOUND -> HttpStatus.NOT_FOUND;
            case INVALID -> HttpStatus.UNPROCESSABLE_ENTITY;
        };
        ProblemDetail body = problemBody(status, "Policy change refused", ex.getMessage());
        body.setProperty("code", ex.code());
        return ResponseEntity.status(status).body(body);
    }

    @ExceptionHandler(InvalidBusinessImpactWindowException.class)
    ResponseEntity<ProblemDetail> invalidBusinessImpactWindow(InvalidBusinessImpactWindowException ex) {
        return problem(HttpStatus.BAD_REQUEST, "Invalid business impact window", ex.getMessage());
    }

    @ExceptionHandler({MethodArgumentNotValidException.class, HandlerMethodValidationException.class})
    ResponseEntity<ProblemDetail> validation(Exception ex) { return problem(HttpStatus.BAD_REQUEST, "Invalid request", "One or more request fields are invalid."); }

    /** A rule the caller broke, in words written for the caller (see {@link InvalidRequestException}). */
    @ExceptionHandler(InvalidRequestException.class)
    ResponseEntity<ProblemDetail> invalidRequest(InvalidRequestException ex) { return problem(HttpStatus.BAD_REQUEST, "Invalid request", ex.getMessage()); }

    /**
     * Any other IllegalArgumentException is still a value the request carried, so it is the caller's error and not a
     * server failure. Its message was not written for a caller and is not returned; the log keeps where it came from.
     */
    @ExceptionHandler(IllegalArgumentException.class)
    ResponseEntity<ProblemDetail> invalidArgument(IllegalArgumentException ex) {
        LOG.warn("Request refused with an invalid value. cause={}", SafeErrorLog.describe(ex));
        return problem(HttpStatus.BAD_REQUEST, "Invalid request", "The request contains a value that is not accepted.");
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<ProblemDetail> unreadableBody(HttpMessageNotReadableException ex) {
        return problem(HttpStatus.BAD_REQUEST, "Invalid request", "The request body is missing or is not valid JSON for this endpoint.");
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    ResponseEntity<ProblemDetail> parameterType(MethodArgumentTypeMismatchException ex) {
        return problem(HttpStatus.BAD_REQUEST, "Invalid request", "A request parameter has a value of the wrong type.");
    }

    /** A uniqueness or other constraint is a conflict with what is stored; a value the columns cannot hold is a bad request. */
    @ExceptionHandler(DataIntegrityViolationException.class)
    ResponseEntity<ProblemDetail> dataIntegrity(DataIntegrityViolationException ex) {
        for (Throwable cause = ex; cause != null; cause = cause.getCause() == cause ? null : cause.getCause()) {
            if (cause instanceof ConstraintViolationException) {
                return problem(HttpStatus.CONFLICT, "Request conflict", "The request conflicts with data that is already stored.");
            }
        }
        LOG.warn("Request refused because a value could not be stored. cause={}", SafeErrorLog.describe(ex));
        return problem(HttpStatus.BAD_REQUEST, "Invalid request", "The request contains a value that cannot be stored.");
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<ProblemDetail> unexpected(Exception ex) {
        // Spring MVC's own errors (missing static file, wrong method or media type) keep their 4xx status.
        if (ex instanceof ErrorResponse framework) {
            HttpStatus status = HttpStatus.resolve(framework.getStatusCode().value());
            if (status != null && status.is4xxClientError()) return problem(status, status.getReasonPhrase(), "The request could not be completed.");
        }
        // The only record of a server failure: exception types and code location, no message, body or header value.
        // The trace id the caller received in X-Trace-Id is on this log line through the log pattern.
        LOG.error("Unexpected error answered with 500. cause={}", SafeErrorLog.describe(ex));
        return problem(HttpStatus.INTERNAL_SERVER_ERROR, "Unexpected error", "The request could not be completed safely.");
    }

    private ResponseEntity<ProblemDetail> problem(HttpStatus status, String title, String detail) {
        return ResponseEntity.status(status).body(problemBody(status, title, detail));
    }

    private ProblemDetail problemBody(HttpStatus status, String title, String detail) {
        ProblemDetail body = ProblemDetail.forStatusAndDetail(status, detail);
        body.setTitle(title);
        body.setType(URI.create("about:blank"));
        return body;
    }
}
