package securevault.core.seguridad;

import securevault.comun.Cripto;
import securevault.comun.ExcepcionSeguridad;
import securevault.comun.ExcepcionValidacion;

import securevault.core.dominio.NombreUsuario;
import securevault.core.dominio.Rol;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Token de acceso [Header].[Payload].[Signature], cada parte en Base64URL sin relleno.
 * Header fijo {"alg":"HS256","typ":"SVT"}; la firma es HMAC-SHA256 con una llave que solo conoce el servidor.
 * Payload: {"jti","sub","uid","rol","iat","exp"}, todos como texto.
 */
public final class TokenAcceso {

    private static final String CABECERA = Cripto.b64Url(Cripto.utf8("{\"alg\":\"HS256\",\"typ\":\"SVT\"}"));
    private static final long DURACION_MS = 15 * 60 * 1000L;
    private static final long TOLERANCIA_RELOJ_MS = 30 * 1000L;
    private static final int LONGITUD_MAXIMA = 1024;
    private static final Pattern JSON_PLANO = Pattern.compile(
            "^\\{\"[a-z]+\":\"[A-Za-z0-9_-]*\"(,\"[a-z]+\":\"[A-Za-z0-9_-]*\")*\\}$");
    private static final Pattern PAR = Pattern.compile("\"([a-z]+)\":\"([A-Za-z0-9_-]*)\"");

    private final byte[] llave;

    public TokenAcceso(byte[] llave) {
        this.llave = llave.clone();
    }

    public ReclamosToken emitir(long idUsuario, NombreUsuario usuario, Rol rol, long ahora) {
        String jti = UUID.randomUUID().toString();
        long expira = ahora + DURACION_MS;
        String carga = "{\"jti\":\"" + jti + "\",\"sub\":\"" + usuario.valor() + "\",\"uid\":\"" + idUsuario
                + "\",\"rol\":\"" + rol.name() + "\",\"iat\":\"" + ahora + "\",\"exp\":\"" + expira + "\"}";
        String firmado = CABECERA + "." + Cripto.b64Url(Cripto.utf8(carga));
        String firma = Cripto.b64Url(Cripto.hmacSha256(llave, Cripto.utf8(firmado)));
        return new ReclamosToken(firmado + "." + firma, jti, idUsuario, usuario, rol, expira);
    }

    public ReclamosToken verificar(String token, long ahora) {
        if (token == null || token.length() > LONGITUD_MAXIMA) {
            throw rechazo("longitud de token inválida");
        }
        String[] partes = token.split("\\.", -1);
        if (partes.length != 3) {
            throw rechazo("el token no tiene 3 partes");
        }
        if (!CABECERA.equals(partes[0])) {
            throw rechazo("cabecera no permitida (alg distinto de HS256)");
        }
        String firmaEsperada = Cripto.b64Url(Cripto.hmacSha256(llave, Cripto.utf8(partes[0] + "." + partes[1])));
        if (!Cripto.iguales(Cripto.utf8(firmaEsperada), Cripto.utf8(partes[2]))) {
            throw rechazo("la firma HMAC del token no coincide (token alterado)");
        }
        Map<String, String> reclamos = leerCarga(partes[1]);
        try {
            long expira = Long.parseLong(requerido(reclamos, "exp"));
            long emitido = Long.parseLong(requerido(reclamos, "iat"));
            if (ahora >= expira) {
                throw rechazo("token expirado");
            }
            if (emitido > ahora + TOLERANCIA_RELOJ_MS) {
                throw rechazo("token emitido en el futuro");
            }
            return new ReclamosToken(token, requerido(reclamos, "jti"), Long.parseLong(requerido(reclamos, "uid")),
                    new NombreUsuario(requerido(reclamos, "sub")), Rol.desdeTexto(requerido(reclamos, "rol")), expira);
        } catch (NumberFormatException | ExcepcionValidacion e) {
            throw rechazo("reclamos del token con formato inválido");
        }
    }

    private static Map<String, String> leerCarga(String cargaB64) {
        String json;
        try {
            json = new String(Base64.getUrlDecoder().decode(cargaB64), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw rechazo("carga del token mal codificada");
        }
        if (!JSON_PLANO.matcher(json).matches()) {
            throw rechazo("carga del token con formato inválido");
        }
        Map<String, String> reclamos = new HashMap<>();
        Matcher par = PAR.matcher(json);
        while (par.find()) {
            if (reclamos.put(par.group(1), par.group(2)) != null) {
                throw rechazo("reclamo duplicado en el token");
            }
        }
        return reclamos;
    }

    private static String requerido(Map<String, String> reclamos, String nombre) {
        String valor = reclamos.get(nombre);
        if (valor == null || valor.isEmpty()) {
            throw rechazo("falta el reclamo " + nombre);
        }
        return valor;
    }

    private static ExcepcionSeguridad rechazo(String detalle) {
        return new ExcepcionSeguridad("Token de acceso inválido", detalle);
    }
}
