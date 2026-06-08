package util

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"github.com/free5gc/openapi/models"
	udm_context "github.com/free5gc/udm/internal/context"
	"github.com/free5gc/udm/internal/logger"
)

type NFContextGetter func() *udm_context.UDMContext

type RouterAuthorizationCheck struct {
	serviceName models.ServiceName
}

func NewRouterAuthorizationCheck(serviceName models.ServiceName) *RouterAuthorizationCheck {
	return &RouterAuthorizationCheck{
		serviceName: serviceName,
	}
}

func (rac *RouterAuthorizationCheck) Check(c *gin.Context, udmContext udm_context.NFContext) {
	token := c.Request.Header.Get("Authorization")
	err := udmContext.AuthorizationCheck(token, rac.serviceName)
	if err != nil {
		logger.UtilLog.Debugf("RouterAuthorizationCheck::Check Unauthorized: %s", err.Error())
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		c.Abort()
		return
	}

// =========================================================================
	// BEGIN FINE-GRAINED CONFIG-DRIVEN RBAC PATCH
	// =========================================================================
	tokenStr := strings.TrimPrefix(token, "Bearer ")

	parsedToken, _, jwtErr := new(jwt.Parser).ParseUnverified(tokenStr, jwt.MapClaims{})
	if jwtErr == nil {
		if claims, ok := parsedToken.Claims.(jwt.MapClaims); ok {
			
			// 1. Extract Caller UUID (sub) and Role (nfType)
			var callerInstanceId string
			var callerRole string

			if sub, exists := claims["sub"]; exists {
				if subStr, ok := sub.(string); ok {
					callerInstanceId = subStr
				}
			}
			
			if nfType, exists := claims["nfType"]; exists {
				if nfTypeStr, ok := nfType.(string); ok {
					callerRole = nfTypeStr
				}
			}

			// 2. Define the Policy Structure and Read the File
			type Policy struct {
				Instances map[string][]string `json:"instances"`
				Roles     map[string][]string `json:"roles"`
			}
			
			configPath := "/free5gc/config/authorized_nfs.json"
			fileBytes, fileErr := os.ReadFile(configPath)
			
			var policy Policy
			if fileErr == nil {
				json.Unmarshal(fileBytes, &policy)
			} else {
				logger.UtilLog.Warnf("Could not read %s. Defaulting to strict lockdown.", configPath)
			}

			// 3. Identify Request Path and Method
			requestMethod := c.Request.Method
			requestPath := c.Request.URL.Path
			isSubscriptionPath := strings.Contains(requestPath, "/sdm-subscriptions")

			// 4. Verify Fine-Grained Permissions
			if isSubscriptionPath {
				isAllowed := false

				// Check if the UUID is granted permission for this specific HTTP method
				if allowedMethods, exists := policy.Instances[callerInstanceId]; exists {
					for _, method := range allowedMethods {
						if method == requestMethod {
							isAllowed = true
							break
						}
					}
				}

				// If the UUID didn't explicitly allow it, check if their general Role allows it
				if !isAllowed {
					if allowedMethods, exists := policy.Roles[callerRole]; exists {
						for _, method := range allowedMethods {
							if method == requestMethod {
								isAllowed = true
								break
							}
						}
					}
				}

				// 5. Enforce the Boundary
				// Block if they are trying to Create/Modify/Delete without explicit permission
				isStateChangingMethod := requestMethod == http.MethodPost || requestMethod == http.MethodPatch || requestMethod == http.MethodDelete
				
				if isStateChangingMethod && !isAllowed {
					logger.UtilLog.Warnf("FGAC Block: %s (Role: %s) attempted unauthorized %s on %s", callerInstanceId, callerRole, requestMethod, requestPath)
					
					c.JSON(http.StatusForbidden, gin.H{
						"title":  "Forbidden",
						"status": 403,
						"cause":  "METHOD_NOT_ALLOWED_BY_POLICY",
						"detail": "The caller identity lacks the specific method permissions required for this action.",
					})
					c.Abort()
					return
				}
			}
		}
	} else {
		logger.UtilLog.Warnf("Failed to parse JWT for FGAC validation: %v", jwtErr)
	}
	// =========================================================================
	// END FINE-GRAINED CONFIG-DRIVEN RBAC PATCH
	// =========================================================================
	logger.UtilLog.Debugf("RouterAuthorizationCheck::Check Authorized")
}