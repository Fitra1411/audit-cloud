from src.config import setup_logger
from src.scanner import CloudSecurityAuditor

if __name__ == "__main__":
    # 1. Aktifkan penulisan ke file log (otomatis buat folder logs/)
    setup_logger()
    
    # 2. Panggil sistem auditor
    auditor = CloudSecurityAuditor()
    
    # 3. Jalankan audit
    auditor.run()