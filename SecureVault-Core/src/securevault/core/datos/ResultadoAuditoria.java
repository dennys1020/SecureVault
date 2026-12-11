package securevault.core.datos;

public final class ResultadoAuditoria {

    private final boolean integra;
    private final long registrosRevisados;
    private final long idRuptura;
    private final String motivo;

    private ResultadoAuditoria(boolean integra, long registrosRevisados, long idRuptura, String motivo) {
        this.integra = integra;
        this.registrosRevisados = registrosRevisados;
        this.idRuptura = idRuptura;
        this.motivo = motivo;
    }

    static ResultadoAuditoria integra(long registrosRevisados) {
        return new ResultadoAuditoria(true, registrosRevisados, 0, "Cadena SHA-256 íntegra");
    }

    static ResultadoAuditoria rota(long registrosRevisados, long idRuptura, String motivo) {
        return new ResultadoAuditoria(false, registrosRevisados, idRuptura, motivo);
    }

    public boolean integra() { return integra; }
    public long registrosRevisados() { return registrosRevisados; }

    public long idRuptura() { return idRuptura; }
    public String motivo() { return motivo; }
}
