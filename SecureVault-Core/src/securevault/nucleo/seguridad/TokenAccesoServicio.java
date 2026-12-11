package securevault.nucleo.seguridad;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import securevault.comun.CriptoComun;
import securevault.comun.NombreUsuario;
import securevault.comun.Rol;
import securevault.comun.ValidacionExcepcion;
import securevault.comun.ViolacionSeguridadExcepcion;
import securevault.nucleo.dominio.ReclamosToken;
import securevault.nucleo.dominio.UsuarioRegistrado;

public final class TokenAccesoServicio {

    private static final String ENCABEZADO = CriptoComun.aBase64Url(
            CriptoComun.aUtf8("{\"alg\":\"HS256\",\"typ\":\"SVT\"}"));
    private static final long DURACION_MILISEGUNDOS = 15 * 60 * 1000L;
    private static final long TOLERANCIA_RELOJ_MILISEGUNDOS = 30 * 1000L;
    private static final int LONGITUD_MAXIMA_TOKEN = 1024;
    private static final Pattern JSON_PLANO = Pattern.compile(
            "^\\{\"[a-z]+\":\"[A-Za-z0-9_-]*\"(,\"[a-z]+\":\"[A-Za-z0-9_-]*\")*\\}$");
    private static final Pattern PAR_RECLAMO = Pattern.compile("\"([a-z]+)\":\"([A-Za-z0-9_-]*)\"");
    private static final String SEPARADOR_PARTES = ".";
    private static final String PATRON_SEPARADOR_PARTES = Pattern.quote(SEPARADOR_PARTES);
    private static final int SIN_LIMITE_DIVISION = -1;
    private static final int CANTIDAD_PARTES = 3;
    private static final int INDICE_ENCABEZADO = 0;
    private static final int INDICE_CARGA = 1;
    private static final int INDICE_FIRMA = 2;
    private static final int GRUPO_NOMBRE_RECLAMO = 1;
    private static final int GRUPO_VALOR_RECLAMO = 2;
    private static final String RECLAMO_ID_TOKEN = "jti";
    private static final String RECLAMO_SUJETO = "sub";
    private static final String RECLAMO_ID_USUARIO = "uid";
    private static final String RECLAMO_ROL = "rol";
    private static final String RECLAMO_EMITIDO_EN = "iat";
    private static final String RECLAMO_EXPIRACION = "exp";
    private static final String FORMATO_CARGA =
            "{\"jti\":\"%s\",\"sub\":\"%s\",\"uid\":\"%d\",\"rol\":\"%s\",\"iat\":\"%d\",\"exp\":\"%d\"}";
    private static final String TOKEN_INVALIDO = "Token de acceso inválido";
    private static final String LONGITUD_INVALIDA = "longitud de token inválida";
    private static final String CANTIDAD_PARTES_INCORRECTA = "el token no tiene 3 partes";
    private static final String ENCABEZADO_NO_PERMITIDO = "cabecera no permitida (alg distinto de HS256)";
    private static final String FIRMA_NO_COINCIDE = "la firma HMAC del token no coincide (token alterado)";
    private static final String TOKEN_EXPIRADO = "token expirado";
    private static final String EMITIDO_EN_FUTURO = "token emitido en el futuro";
    private static final String RECLAMOS_INVALIDOS = "reclamos del token con formato inválido";
    private static final String CODIFICACION_CARGA_INVALIDA = "carga del token mal codificada";
    private static final String CARGA_INVALIDA = "carga del token con formato inválido";
    private static final String RECLAMO_DUPLICADO = "reclamo duplicado en el token";
    private static final String RECLAMO_FALTANTE = "falta el reclamo ";

    private final byte[] llave;

    public TokenAccesoServicio(byte[] llave) {
        this.llave = llave.clone();
    }

    public ReclamosToken emitirToken(UsuarioRegistrado usuario, long ahora) {
        ReclamosToken reclamos = new ReclamosToken();
        reclamos.setIdToken(UUID.randomUUID().toString());
        reclamos.setIdUsuario(usuario.getId());
        reclamos.setNombreUsuario(usuario.getNombreUsuario());
        reclamos.setRol(usuario.getRol());
        reclamos.setExpiraEn(ahora + DURACION_MILISEGUNDOS);
        String carga = String.format(Locale.ROOT, FORMATO_CARGA, reclamos.getIdToken(),
                usuario.getNombreUsuario().getValor(), usuario.getId(), usuario.getRol().getCodigo(), ahora,
                reclamos.getExpiraEn());
        String contenidoFirmado = ENCABEZADO + SEPARADOR_PARTES + CriptoComun.aBase64Url(CriptoComun.aUtf8(carga));
        reclamos.setToken(contenidoFirmado + SEPARADOR_PARTES + firmar(contenidoFirmado));
        return reclamos;
    }

    public ReclamosToken verificarToken(String token, long ahora) {
        if (token == null || token.length() > LONGITUD_MAXIMA_TOKEN) {
            throw construirRechazo(LONGITUD_INVALIDA);
        }
        String[] partes = token.split(PATRON_SEPARADOR_PARTES, SIN_LIMITE_DIVISION);
        if (partes.length != CANTIDAD_PARTES) {
            throw construirRechazo(CANTIDAD_PARTES_INCORRECTA);
        }
        if (!ENCABEZADO.equals(partes[INDICE_ENCABEZADO])) {
            throw construirRechazo(ENCABEZADO_NO_PERMITIDO);
        }
        String firmaEsperada = firmar(partes[INDICE_ENCABEZADO] + SEPARADOR_PARTES + partes[INDICE_CARGA]);
        if (!CriptoComun.sonIguales(CriptoComun.aUtf8(firmaEsperada),
                CriptoComun.aUtf8(partes[INDICE_FIRMA]))) {
            throw construirRechazo(FIRMA_NO_COINCIDE);
        }
        return leerReclamos(token, leerCarga(partes[INDICE_CARGA]), ahora);
    }

    private String firmar(String contenido) {
        return CriptoComun.aBase64Url(CriptoComun.hmacSha256(llave, CriptoComun.aUtf8(contenido)));
    }

    private static ReclamosToken leerReclamos(String token, Map<String, String> reclamosPorNombre, long ahora) {
        try {
            long expiraEn = Long.parseLong(getReclamoRequerido(reclamosPorNombre, RECLAMO_EXPIRACION));
            long emitidoEn = Long.parseLong(getReclamoRequerido(reclamosPorNombre, RECLAMO_EMITIDO_EN));
            if (ahora >= expiraEn) {
                throw construirRechazo(TOKEN_EXPIRADO);
            }
            if (emitidoEn > ahora + TOLERANCIA_RELOJ_MILISEGUNDOS) {
                throw construirRechazo(EMITIDO_EN_FUTURO);
            }
            ReclamosToken reclamos = new ReclamosToken();
            reclamos.setToken(token);
            reclamos.setIdToken(getReclamoRequerido(reclamosPorNombre, RECLAMO_ID_TOKEN));
            reclamos.setIdUsuario(Long.parseLong(getReclamoRequerido(reclamosPorNombre, RECLAMO_ID_USUARIO)));
            reclamos.setNombreUsuario(new NombreUsuario(getReclamoRequerido(reclamosPorNombre, RECLAMO_SUJETO)));
            reclamos.setRol(Rol.desdeCodigo(getReclamoRequerido(reclamosPorNombre, RECLAMO_ROL)));
            reclamos.setExpiraEn(expiraEn);
            return reclamos;
        } catch (NumberFormatException | ValidacionExcepcion e) {
            throw construirRechazo(RECLAMOS_INVALIDOS);
        }
    }

    private static Map<String, String> leerCarga(String cargaBase64) {
        String json;
        try {
            json = new String(Base64.getUrlDecoder().decode(cargaBase64), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw construirRechazo(CODIFICACION_CARGA_INVALIDA);
        }
        if (!JSON_PLANO.matcher(json).matches()) {
            throw construirRechazo(CARGA_INVALIDA);
        }
        Map<String, String> reclamosPorNombre = new HashMap<>();
        Matcher parReclamo = PAR_RECLAMO.matcher(json);
        while (parReclamo.find()) {
            if (reclamosPorNombre.put(parReclamo.group(GRUPO_NOMBRE_RECLAMO),
                    parReclamo.group(GRUPO_VALOR_RECLAMO)) != null) {
                throw construirRechazo(RECLAMO_DUPLICADO);
            }
        }
        return reclamosPorNombre;
    }

    private static String getReclamoRequerido(Map<String, String> reclamosPorNombre, String nombre) {
        String valor = reclamosPorNombre.get(nombre);
        if (valor == null || valor.isEmpty()) {
            throw construirRechazo(RECLAMO_FALTANTE + nombre);
        }
        return valor;
    }

    private static ViolacionSeguridadExcepcion construirRechazo(String detalleInterno) {
        return new ViolacionSeguridadExcepcion(TOKEN_INVALIDO, detalleInterno);
    }
}
