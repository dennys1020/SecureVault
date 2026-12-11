package securevault.nucleo.dominio;

public class ResultadoAuditoria {

    private static final String MOTIVO_INTEGRA = "Cadena SHA-256 íntegra";
    private static final long SIN_REGISTRO_ROTO = 0L;

    private boolean esIntegra;
    private long registrosRevisados;
    private long idRegistroRoto;
    private String motivo;

    public ResultadoAuditoria() {
    }

    public static ResultadoAuditoria integra(long registrosRevisados) {
        ResultadoAuditoria resultado = new ResultadoAuditoria();
        resultado.setIntegra(true);
        resultado.setRegistrosRevisados(registrosRevisados);
        resultado.setIdRegistroRoto(SIN_REGISTRO_ROTO);
        resultado.setMotivo(MOTIVO_INTEGRA);
        return resultado;
    }

    public static ResultadoAuditoria rota(long registrosRevisados, long idRegistroRoto, String motivo) {
        ResultadoAuditoria resultado = new ResultadoAuditoria();
        resultado.setIntegra(false);
        resultado.setRegistrosRevisados(registrosRevisados);
        resultado.setIdRegistroRoto(idRegistroRoto);
        resultado.setMotivo(motivo);
        return resultado;
    }

    public boolean esIntegra() {
        return esIntegra;
    }

    public void setIntegra(boolean esIntegra) {
        this.esIntegra = esIntegra;
    }

    public long getRegistrosRevisados() {
        return registrosRevisados;
    }

    public void setRegistrosRevisados(long registrosRevisados) {
        this.registrosRevisados = registrosRevisados;
    }

    public long getIdRegistroRoto() {
        return idRegistroRoto;
    }

    public void setIdRegistroRoto(long idRegistroRoto) {
        this.idRegistroRoto = idRegistroRoto;
    }

    public String getMotivo() {
        return motivo;
    }

    public void setMotivo(String motivo) {
        this.motivo = motivo;
    }
}
