/*
 * Встроенное правило для тестового файла EICAR.
 * Сигнатура записана двумя частями: целиком строка EICAR в этом файле не встречается,
 * поэтому сам файл правил не детектируется антивирусами.
 */
rule EICAR_Test_File
{
    meta:
        description = "Тестовый файл EICAR (не вредоносный, проверка работы антивируса)"
        author = "avcore"
        score = 100

    strings:
        $start = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
        $tail = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $start at 0 and $tail and filesize < 256
}
