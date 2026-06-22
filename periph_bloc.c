#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/blkdev.h>
#include <linux/slab.h>
#include <linux/moduleparam.h>
#include <linux/vmalloc.h>
#include <linux/blk-mq.h>
#include <crypto/skcipher.h>
#include <linux/scatterlist.h>
#include <crypto/aes.h>


#define CRYPTO_CAESAR 0
#define CRYPTO_AES    1



MODULE_LICENSE("GPL");
MODULE_AUTHOR("yasmine et laura");
MODULE_DESCRIPTION("Périphérique bloc chiffré (César/AES) basé sur fichier");



static char *filename = "diskfile.img";
module_param(filename, charp, 0644);
MODULE_PARM_DESC(filename, "Nom du fichier dans /tmp");

static int shift = 3;
module_param(shift, int, 0644);
MODULE_PARM_DESC(shift, "Décalage César (non utilisé avec AES)");

static int crypto_mode = CRYPTO_CAESAR;
module_param(crypto_mode, int, 0644);

static unsigned long disk_size_kb = 51200;
module_param(disk_size_kb, ulong, 0444);
MODULE_PARM_DESC(disk_size_kb, "Taille du disque en Ko");

static int max_part = 16;
module_param(max_part, int, 0444);
MODULE_PARM_DESC(max_part, "Nombre de mineurs (partitions)");

struct fileblk_dev {
    struct gendisk        *disk;
    struct blk_mq_tag_set  tag_set;
    struct file           *bfile;
    loff_t                 size;
};

static struct fileblk_dev *dev;
static int major;

static struct crypto_skcipher *tfm = NULL;

static u8 aes_key[32] = {
    0x12, 0x34, 0x56, 0x78,
    0x9a, 0xbc, 0xde, 0xf0,
    0x12, 0x34, 0x56, 0x78,
    0x9a, 0xbc, 0xde, 0xf0,
    0x12, 0x34, 0x56, 0x78,
    0x9a, 0xbc, 0xde, 0xf0,
    0x12, 0x34, 0x56, 0x78,
    0x9a, 0xbc, 0xde, 0xf0
};

static void encrypt_buffer(char *buf, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++)
        buf[i] = (unsigned char)buf[i] + shift;
}

static void decrypt_buffer(char *buf, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++)
        buf[i] = (unsigned char)buf[i] - shift;
}




static int crypto_init(void)
{
    tfm = crypto_alloc_skcipher("cbc(aes)", 0, 0);
    if (IS_ERR(tfm)) {
        pr_err("cryptoblk: erreur allocation AES: %ld\n", PTR_ERR(tfm));
        return PTR_ERR(tfm);
    }

    if (crypto_skcipher_setkey(tfm, aes_key, sizeof(aes_key))) {
        pr_err("cryptoblk: erreur setkey\n");
        crypto_free_skcipher(tfm);
        return -EKEYREJECTED;
    }

    pr_info("cryptoblk: AES-CBC initialisé\n");
    return 0;
}

static void crypto_exit(void)
{
    if (tfm)
        crypto_free_skcipher(tfm);
}

static int aes_crypt(char *buf, size_t len, int encrypt)
{
    struct skcipher_request *req;
    struct scatterlist       sg;
    DECLARE_CRYPTO_WAIT(wait);
    u8  iv[16] = {0};
    int err;

    if (len % AES_BLOCK_SIZE != 0) {
        pr_err("cryptoblk: taille %zu non multiple de 16\n", len);
        return -EINVAL;
    }

    req = skcipher_request_alloc(tfm, GFP_KERNEL);
    if (!req) {
        pr_err("cryptoblk: impossible d'allouer la requête\n");
        return -ENOMEM;
    }

    sg_init_one(&sg, buf, len);
    skcipher_request_set_callback(req,
        CRYPTO_TFM_REQ_MAY_BACKLOG | CRYPTO_TFM_REQ_MAY_SLEEP,
        crypto_req_done, &wait);
    skcipher_request_set_crypt(req, &sg, &sg, len, iv);

    if (encrypt)
        err = crypto_wait_req(crypto_skcipher_encrypt(req), &wait);
    else
        err = crypto_wait_req(crypto_skcipher_decrypt(req), &wait);

    skcipher_request_free(req);

    if (err)
        pr_err("cryptoblk: erreur AES: %d\n", err);

    return err;
}

static int crypto_process(char *buf, size_t len, int encrypt)
{
    switch (crypto_mode) {

    case CRYPTO_CAESAR:
        if (encrypt)
            encrypt_buffer(buf, len);
        else
            decrypt_buffer(buf, len);
        return 0;

    case CRYPTO_AES:
        return aes_crypt(buf, len, encrypt);

    default:
        return -EINVAL;
    }
}

static int fileblk_transfer(struct bio_vec *bvec, enum req_op op, loff_t pos)
{
    int    ret  = 0;
    size_t len  = bvec->bv_len;
    char  *buffer = kmalloc(len, GFP_KERNEL);

    if (!buffer)
        return -ENOMEM;

    /* Vérification AES */
    if (crypto_mode == CRYPTO_AES && (len % 16 != 0)) {
        pr_err("cryptoblk: taille non multiple de 16\n");
        ret = -EINVAL;
        goto out;
    }

    if (op == REQ_OP_WRITE) {

        memcpy_from_bvec(buffer, bvec);

        ret = crypto_process(buffer, len, 1);
        if (ret)
            goto out;

        ret = kernel_write(dev->bfile, buffer, len, &pos);
        ret = (ret == len) ? 0 : -EIO;

    } else if (op == REQ_OP_READ) {

        ret = kernel_read(dev->bfile, buffer, len, &pos);
        if (ret != len) {
            ret = -EIO;
            goto out;
        }

        ret = crypto_process(buffer, len, 0);
        if (ret)
            goto out;

        memcpy_to_bvec(bvec, buffer);
        ret = 0;

    } else {
        ret = -EOPNOTSUPP;
    }

out:
    kfree(buffer);
    return ret;
}


static blk_status_t fileblk_queue_rq(struct blk_mq_hw_ctx *hctx,
                                      const struct blk_mq_queue_data *bd)
{
    struct request     *rq     = bd->rq;
    struct bio_vec      bvec;
    struct req_iterator iter;
    blk_status_t        status = BLK_STS_OK;
    loff_t              pos    = blk_rq_pos(rq) << SECTOR_SHIFT;

    blk_mq_start_request(rq);

    rq_for_each_segment(bvec, rq, iter) {
        int err = fileblk_transfer(&bvec, req_op(rq), pos);
        if (err) {
            status = BLK_STS_IOERR;
            break;
        }
        pos += bvec.bv_len;
    }

    blk_mq_end_request(rq, status);
    return status;
}

static const struct blk_mq_ops fileblk_mq_ops = {
    .queue_rq = fileblk_queue_rq,
};

static const struct block_device_operations fileblk_fops = {
    .owner = THIS_MODULE,
};

static int init_backing_file(void)
{
    char  *zero;
    loff_t pos = 0;
    long   i;
    ssize_t n;

    zero = kzalloc(512, GFP_KERNEL);
    if (!zero)
        return -ENOMEM;

    /* chiffre les zéros avec le mode actuel */
    crypto_process(zero, 512, 1);

    /* écrit disk_size_kb * 2 secteurs */
    for (i = 0; i < disk_size_kb * 2; i++) {
        n = kernel_write(dev->bfile, zero, 512, &pos);
        if (n != 512) {
            kfree(zero);
            return -EIO;
        }
    }

    kfree(zero);
    pr_info("cryptoblk: fichier initialisé (%lu Ko)\n", disk_size_kb);
    return 0;
}



static int fileblk_alloc(void)
{
    struct gendisk *disk;
    struct queue_limits lim = {
        .physical_block_size = 512,
    };
    char fullpath[256];
    int  err;

    snprintf(fullpath, sizeof(fullpath), "/tmp/%s", filename);

    dev->bfile = filp_open(fullpath, O_RDWR | O_CREAT | O_LARGEFILE, 0644);
    if (IS_ERR(dev->bfile)) {
        pr_err("cryptoblk: impossible d'ouvrir %s\n", fullpath);
        return PTR_ERR(dev->bfile);
    }

    err = init_backing_file();
    if (err) {
        pr_err("cryptoblk: échec initialisation fichier\n");
        filp_close(dev->bfile, NULL);
        return err;
    }
    dev->size = disk_size_kb * 1024;

    memset(&dev->tag_set, 0, sizeof(dev->tag_set));
    dev->tag_set.ops          = &fileblk_mq_ops;
    dev->tag_set.nr_hw_queues = 1;
    dev->tag_set.queue_depth  = 128;
    dev->tag_set.numa_node    = NUMA_NO_NODE;
    dev->tag_set.cmd_size     = 0;
    dev->tag_set.driver_data  = dev;

    err = blk_mq_alloc_tag_set(&dev->tag_set);
    if (err)
        goto err_fclose;

    disk = dev->disk = blk_mq_alloc_disk(&dev->tag_set, &lim, dev);
    if (IS_ERR(disk)) {
        err = PTR_ERR(disk);
        goto err_tags;
    }

    disk->major        = major;
    disk->first_minor  = 0;
    disk->minors       = max_part;
    disk->fops         = &fileblk_fops;
    disk->private_data = dev;
    snprintf(disk->disk_name, DISK_NAME_LEN, "cryptoblk0");
    set_capacity(disk, dev->size >> SECTOR_SHIFT);

    err = add_disk(disk);
    if (err)
        goto err_disk;

    pr_info("cryptoblk: disque créé — fichier=%s taille=%lu Ko\n",
            fullpath, disk_size_kb);
    return 0;

err_disk:
    put_disk(disk);
err_tags:
    blk_mq_free_tag_set(&dev->tag_set);
err_fclose:
    if(dev->bfile){
        filp_close(dev->bfile, NULL);
    }
    return err;
}

static void fileblk_cleanup(void)
{
    del_gendisk(dev->disk);
    put_disk(dev->disk);
    blk_mq_free_tag_set(&dev->tag_set);
    if(dev->bfile){
        filp_close(dev->bfile, NULL);
    }
    kfree(dev);
}

static int __init cryptoblk_init(void)
{
    int err;

    err = crypto_init();
    if (err) {
        pr_err("cryptoblk: échec init AES\n");
        return err;
    }

    major = register_blkdev(0, "cryptoblk");
    if (major < 0) {
        pr_err("cryptoblk: register_blkdev a échoué\n");
        crypto_exit();
        return -EIO;
    }

    dev = kzalloc(sizeof(*dev), GFP_KERNEL);
    if (!dev) {
        err = -ENOMEM;
        goto err_unreg;
    }

    err = fileblk_alloc();
    if (err)
        goto err_free;

    pr_info("cryptoblk: module chargé\n");
    return 0;

err_free:
    kfree(dev);
err_unreg:
    unregister_blkdev(major, "cryptoblk");
    crypto_exit();
    pr_info("cryptoblk: échec du chargement\n");
    return err;
}

static void __exit cryptoblk_exit(void)
{
    fileblk_cleanup();
    unregister_blkdev(major, "cryptoblk");
    crypto_exit();
    pr_info("cryptoblk: module déchargé\n");
}

module_init(cryptoblk_init);
module_exit(cryptoblk_exit);
