# Tips

## 一个设备多个Key或Key别名

> [!NOTE]
> 设备token可能会随时间变化.如有多Key使用需求,直接在App中添加多次服务器即可.如果需要使用别名,先在App中添加一次服务器,在数据库中手动修改Key为别名,随后在App中使用重置Key功能指定Key别名.

在KV或D1数据库中, 按如下格式手动修改数据:

D1:
```
id  key                     token
1   short_key               00fc13adff785122b4ad28809a3420982341241421348097878e577c991de8f0
2   t8eb6ELE5ZzyVxhIe9icA8  00fc13adff785122b4ad28809a3420982341241421348097878e577c991de8f0
3   meSud8TZYBoyAi6cKuBNLi  00fc13adff785122b4ad28809a3420982341241421348097878e577c991de8f0
```

KV:
```
key                     value
short_key               00fc13adff785122b4ad28809a3420982341241421348097878e577c991de8f0
t8eb6ELE5ZzyVxhIe9icA8  00fc13adff785122b4ad28809a3420982341241421348097878e577c991de8f0
meSud8TZYBoyAi6cKuBNLi  00fc13adff785122b4ad28809a3420982341241421348097878e577c991de8f0
```

这样, 就可以使用自定义的Key向设备发送信息

## 根路径与认证

使用 Worker 变量 `ROOT_PATH` 和密钥 `BASIC_AUTH`。D1 支持独立的 `REGISTRATION_AUTH` 密钥。请参阅 [D1 全新部署指南](d1.md)。

## D1 数据库 Console 管理

### 清理测试或Deleted设备

清理所有测试设备

```
DELETE FROM devices WHERE token = '0000test0device0token0000';
```

清理所有deleted设备

```
DELETE FROM devices WHERE token = 'deleted';
```

### 设置AUTOINCREACE的值

将 desiered_value 替换为想要的值

```
UPDATE sqlite_sequence SET seq = desiered_value WHERE name = 'devices';
```

### 移动ID

将某一ID之后的ID向前移动

```
UPDATE devices SET id = id - desiered_distance WHERE id > desiered_index;
```

移动不连续的ID, 每次移动一个不连续ID

```
UPDATE devices
SET id = new_id
FROM (
    SELECT id, ROW_NUMBER() OVER (ORDER BY rowid) AS new_id
    FROM devices
) AS new_ids
WHERE devices.id = new_ids.id;
```
