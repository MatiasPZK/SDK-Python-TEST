"""
Sistema de autenticación OAuth2 para la API de Helipagos.
"""
import time
import threading
import logging
from typing import Optional, Dict, Any
from datetime import datetime, timedelta

from .http_client import HTTPClient
from ..types.common import (
    AuthenticationError,
    ValidationError
)


class TokenInfo:
    """Información del token de acceso."""
    
    def __init__(
        self,
        access_token: str,
        token_type: str = "Bearer",
        expires_in: Optional[int] = None,
        scope: Optional[str] = None,
        is_permanent: bool = True
    ):
        self.access_token = access_token
        self.token_type = token_type
        self.expires_in = expires_in
        self.scope = scope
        self.is_permanent = is_permanent
        self.created_at = time.time()
        
        if is_permanent or expires_in is None:
            self.expires_at = None
        else:
            self.expires_at = self.created_at + expires_in

    def is_valid(self, buffer_seconds: int = 30) -> bool:
        """
        Verifica si el token es válido.
        
        Args:
            buffer_seconds: Segundos de buffer antes de la expiración (ignorado para tokens permanentes)
            
        Returns:
            True si el token es válido
        """

        if self.is_permanent or self.expires_at is None:
            return True
            
        return time.time() < (self.expires_at - buffer_seconds)

    def expires_in_seconds(self) -> Optional[int]:
        """Retorna cuántos segundos quedan para que expire el token, o None si es permanente."""
        if self.is_permanent or self.expires_at is None:
            return None
            
        return max(0, int(self.expires_at - time.time()))

    def __repr__(self) -> str:
        if self.is_permanent:
            return "TokenInfo(permanent=True)"
        return f"TokenInfo(expires_in={self.expires_in_seconds()}s)"


class AuthManager:
    """
    Gestor de autenticación OAuth2 para Helipagos.
    
    Maneja automáticamente la obtención y renovación de tokens de acceso
    usando el flujo client_credentials.
    """

    def __init__(self, http_client: HTTPClient):
        """
        Inicializa el gestor de autenticación.
        
        Args:
            http_client: Cliente HTTP para realizar peticiones
        """
        self.http_client = http_client
        self.logger = logging.getLogger(__name__)
        
        self._token_info: Optional[TokenInfo] = None
        
        self._lock = threading.Lock()
        
        self._refreshing = False

    @property
    def has_valid_token(self) -> bool:
        """Verifica si hay un token válido disponible."""
        with self._lock:
            return self._token_info is not None and self._token_info.is_valid()

    @property
    def token_expires_in(self) -> Optional[int]:
        """Retorna cuántos segundos quedan para que expire el token actual, o None si es permanente."""
        with self._lock:
            if self._token_info is None:
                return 0
            return self._token_info.expires_in_seconds()

    def get_access_token(self, force_refresh: bool = False) -> str:
        """
        Obtiene un token de acceso válido.
        
        Args:
            force_refresh: Forzar la renovación del token aunque sea válido
            
        Returns:
            Token de acceso válido
            
        Raises:
            AuthenticationError: Si no se puede obtener el token
        """
        with self._lock:
            if force_refresh or not self.has_valid_token:
                self._refresh_token()
            
            if self._token_info is None:
                raise AuthenticationError("No se pudo obtener un token de acceso")
            
            return self._token_info.access_token

    def _refresh_token(self) -> None:
        """
        Renueva el token de acceso usando client_credentials.
        
        Raises:
            AuthenticationError: Si no se puede renovar el token
        """
        if self._refreshing:
            time.sleep(0.1)
            return

        self._refreshing = True
        
        try:
            self.logger.debug("Renovando token de acceso...")
            
            token_data = {
                "grant_type": "client_credentials",
                "client_id": self.http_client.config.client_id,
                "client_secret": self.http_client.config.client_secret
            }
            
            auth_url = "/oauth/token" 
            
            response = self.http_client.post(
                endpoint=auth_url,
                data=token_data,
                headers={"Content-Type": "application/json"}
            )
            
            if not response.success:
                error_msg = "Error desconocido"
                error_code = "UNKNOWN_ERROR"
                
                if response.error:
                    error_msg = response.error.message
                    error_code = response.error.code
                    
                    if response.error.details:
                        self.logger.error(
                            f"Detalles del error de autenticación: {response.error.details}"
                        )
                
                raise AuthenticationError(f"Error de autenticación ({error_code}): {error_msg}")
            
            if not response.data:
                raise AuthenticationError("Respuesta vacía del servidor de autenticación")
            
            token_data = response.data
            
  
            if "access_token" not in token_data:
                raise AuthenticationError("Token de acceso no encontrado en la respuesta")
            
            self._token_info = TokenInfo(
                access_token=token_data["access_token"],
                token_type=token_data.get("token_type", "Bearer"),
                expires_in=token_data.get("expires_in"), 
                scope=token_data.get("scope"),
                is_permanent=True  
            )
            
            if self._token_info.is_permanent:
                self.logger.info("Token obtenido exitosamente (permanente - no expira)")
            else:
                expires_in = self._token_info.expires_in or "desconocido"
                self.logger.info(f"Token renovado exitosamente. Expira en {expires_in} segundos")
            
        except AuthenticationError:
            raise
        except Exception as e:
            self.logger.error(f"Error inesperado al renovar token: {str(e)}")
            raise AuthenticationError(f"Error inesperado al renovar token: {str(e)}")
        finally:
            self._refreshing = False

    def revoke_token(self) -> bool:
        """
        Revoca el token actual (si es soportado por la API).
        
        Returns:
            True si el token fue revocado exitosamente
        """
        with self._lock:
            if self._token_info is None:
                return True
            
            try:
                self.logger.debug("Revocando token de acceso...")
                
                response = self.http_client.post(
                    endpoint="/oauth/revoke",
                    data={"token": self._token_info.access_token},
                    auth_token=self._token_info.access_token
                )
                
                success = response.success
                

                self._token_info = None
                
                if success:
                    self.logger.info("Token revocado exitosamente")
                else:
                    self.logger.warning("No se pudo revocar el token en el servidor")
                
                return success
                
            except Exception as e:
                self.logger.error(f"Error al revocar token: {str(e)}")

                self._token_info = None
                return False

    def clear_token(self) -> None:
        """Limpia el token actual sin intentar revocarlo."""
        with self._lock:
            self._token_info = None
            self.logger.debug("Token limpiado localmente")

    def get_token_info(self) -> Optional[Dict[str, Any]]:
        """
        Obtiene información sobre el token actual.
        
        Returns:
            Dictionary con información del token o None si no hay token
        """
        with self._lock:
            if self._token_info is None:
                return None
            
            return {
                "token_type": self._token_info.token_type,
                "is_permanent": self._token_info.is_permanent,
                "expires_in": self._token_info.expires_in_seconds(),
                "scope": self._token_info.scope,
                "created_at": datetime.fromtimestamp(self._token_info.created_at).isoformat(),
                "expires_at": datetime.fromtimestamp(self._token_info.expires_at).isoformat() if self._token_info.expires_at else None
            }

    def validate_token_manually(self, token: str) -> bool:
        """
        Valida manualmente un token (útil para testing o debugging).
        
        Args:
            token: Token a validar
            
        Returns:
            True si el token es válido
        """
        try:

            response = self.http_client.get(
                endpoint="/auth/validate",
                auth_token=token
            )
            return response.success
        except Exception:
            return False

    def get_token_claims(self) -> Optional[Dict[str, Any]]:
        """
        Obtiene los claims del token actual (si es JWT).
        
        Returns:
            Dictionary con los claims del token o None
        """
        if not self._token_info:
            return None
            
        try:
            import base64
            import json
            
            token_parts = self._token_info.access_token.split('.')
            if len(token_parts) != 3:
                return None
            
            payload = token_parts[1]
 
            payload += '=' * (4 - len(payload) % 4)
            
            decoded_bytes = base64.urlsafe_b64decode(payload)
            claims = json.loads(decoded_bytes.decode('utf-8'))
            
            return claims
            
        except Exception as e:
            self.logger.debug(f"No se pudieron extraer claims del token: {str(e)}")
            return None

    def __repr__(self) -> str:
        """Representación string del AuthManager."""
        if self._token_info:
            if self._token_info.is_permanent:
                return "AuthManager(has_token=True, permanent=True)"
            expires_in = self._token_info.expires_in_seconds()
            return f"AuthManager(has_token=True, expires_in={expires_in}s)"
        return "AuthManager(has_token=False)"